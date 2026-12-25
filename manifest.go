package main

import (
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc64"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var crc64Table = crc64.MakeTable(crc64.ECMA)

func newFastHasher() hash.Hash {
	return crc64.New(crc64Table)
}

// FileEntry describes a single file exposed in /manifest.json.
type FileEntry struct {
	Path  string `json:"path"`  // Forward-slash relative path
	Size  int64  `json:"size"`  // Bytes
	Mtime int64  `json:"mtime"` // Unix nanoseconds
	Hash  string `json:"hash"`  // Lowercase hex CRC64-ECMA checksum
}

type hashCacheEntry struct {
	size  int64
	mtime int64
	hash  string
}

type manifestBuilder struct {
	root  string
	mu    sync.Mutex
	cache map[string]hashCacheEntry
}

func newManifestBuilder(root string) (*manifestBuilder, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &manifestBuilder{
		root:  abs,
		cache: make(map[string]hashCacheEntry),
	}, nil
}

func (m *manifestBuilder) build() ([]FileEntry, string, error) {
	var entries []FileEntry
	seen := make(map[string]struct{})
	hashed := 0
	count := 0

	err := filepath.WalkDir(m.root, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			log.Printf("manifest walk error at %s: %v", fullPath, walkErr)
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		// Skip symlinks and non-regular files to stay strictly inside root.
		info, err := d.Info()
		if err != nil {
			log.Printf("manifest stat error at %s: %v", fullPath, err)
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		relOS, err := filepath.Rel(m.root, fullPath)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relOS)
		// Skip internal temp files if root happens to be shared.
		if strings.HasSuffix(relSlash, ".incomplete") || strings.HasSuffix(relSlash, ".incomplete.state") {
			return nil
		}

		size := info.Size()
		mtime := info.ModTime().UnixNano()
		seen[relSlash] = struct{}{}
		count++

		sum, ok := m.getCachedHash(relSlash, size, mtime)
		if !ok {
			hashed++
			log.Printf("manifest: hashing file #%d: %s (%s)", count, relSlash, formatBytes(size))
			sum, err = hashFile(fullPath)
			if err != nil {
				log.Printf("manifest: hash error for %s: %v", relSlash, err)
				return fmt.Errorf("hash %s: %w", relSlash, err)
			}
			m.setCachedHash(relSlash, size, mtime, sum)
		}

		entries = append(entries, FileEntry{
			Path:  relSlash,
			Size:  size,
			Mtime: mtime,
			Hash:  sum,
		})
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if hashed > 0 {
		log.Printf("manifest: finished hashing %d file(s) (%d total)", hashed, len(entries))
	}

	m.pruneCache(seen)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	etagHash := newFastHasher()
	for _, e := range entries {
		fmt.Fprintf(etagHash, "%s\x00%d\x00%d\x00%s\n", e.Path, e.Size, e.Mtime, e.Hash)
	}
	etag := `"` + hex.EncodeToString(etagHash.Sum(nil)) + `"`
	return entries, etag, nil
}

func (m *manifestBuilder) getCachedHash(rel string, size, mtime int64) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cache[rel]
	if ok && c.size == size && c.mtime == mtime {
		return c.hash, true
	}
	return "", false
}

func (m *manifestBuilder) setCachedHash(rel string, size, mtime int64, sum string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[rel] = hashCacheEntry{size: size, mtime: mtime, hash: sum}
}

func (m *manifestBuilder) pruneCache(seen map[string]struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.cache {
		if _, ok := seen[k]; !ok {
			delete(m.cache, k)
		}
	}
}

func hashFile(fullPath string) (string, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := newFastHasher()
	buf := make([]byte, 1024*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// resolveSafePath validates that a forward-slash relative path stays strictly within root.
func resolveSafePath(root, relSlash string) (string, error) {
	if relSlash == "" || strings.HasPrefix(relSlash, "/") || strings.Contains(relSlash, "\\") || strings.ContainsRune(relSlash, 0) {
		return "", fmt.Errorf("invalid relative path: %q", relSlash)
	}
	cleaned := path.Clean(relSlash)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes root: %q", relSlash)
	}
	relOS := filepath.FromSlash(cleaned)
	if !filepath.IsLocal(relOS) {
		return "", fmt.Errorf("non-local path rejected: %q", relSlash)
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(rootAbs, relOS)
	if full != rootAbs && !strings.HasPrefix(full, rootAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes root: %q", relSlash)
	}
	return full, nil
}
