package main

import (
	"encoding/hex"
	"encoding/json"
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

const (
	defaultServeCachePath = "mtool-cache.json"
	defaultSyncCachePath  = "mtool-sync-cache.json"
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
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"`
	Hash  string `json:"hash"`
}

func loadHashCache(cachePath string) map[string]hashCacheEntry {
	cache := make(map[string]hashCacheEntry)
	if cachePath == "" {
		return cache
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("cache: failed to read %s: %v (starting fresh)", cachePath, err)
		}
		return cache
	}
	if err := json.Unmarshal(data, &cache); err != nil {
		log.Printf("cache: failed to parse %s: %v (starting fresh)", cachePath, err)
		return make(map[string]hashCacheEntry)
	}
	log.Printf("cache: loaded %d checksum(s) from %s", len(cache), cachePath)
	return cache
}

func saveHashCache(cachePath string, cache map[string]hashCacheEntry) error {
	if cachePath == "" {
		return nil
	}
	data, err := json.Marshal(cache)
	if err != nil {
		return err
	}
	tmp := cachePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cachePath)
}

func isInternalFile(relSlash string) bool {
	base := path.Base(relSlash)
	return relSlash == defaultMtoolDir ||
		strings.HasPrefix(relSlash, defaultMtoolDir+"/") ||
		strings.HasSuffix(relSlash, ".incomplete") ||
		strings.HasSuffix(relSlash, ".incomplete.state") ||
		base == defaultServeCachePath ||
		base == defaultSyncCachePath ||
		base == defaultServeCachePath+".tmp" ||
		base == defaultSyncCachePath+".tmp"
}

type hashFlight struct {
	size  int64
	mtime int64
	done  chan struct{}
	hash  string
	err   error
}

type pendingFile struct {
	rel      string
	fullPath string
	size     int64
	mtime    int64
}

// serveRoot maps an optional single-segment virtual mount name to an absolute local directory.
type serveRoot struct {
	name string // empty for single unprefixed root
	path string // absolute path on disk
}

func validateMountName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid mount name %q", name)
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("invalid mount name %q: must be a single path segment", name)
	}
	return nil
}

// parseServeDirSpecs parses repeatable --dir values.
// A single bare path keeps an empty prefix for backwards compatibility.
// Multiple bare paths derive their prefix from the directory base name.
// Explicit name=/path specs always mount under name/.
func parseServeDirSpecs(specs []string) ([]serveRoot, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("at least one directory is required")
	}
	roots := make([]serveRoot, 0, len(specs))
	seen := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		name, rawPath, hasName := strings.Cut(spec, "=")
		if !hasName {
			name = ""
			rawPath = spec
		}
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" {
			return nil, fmt.Errorf("invalid --dir %q: empty path", spec)
		}
		abs, err := filepath.Abs(rawPath)
		if err != nil {
			return nil, fmt.Errorf("invalid --dir %q: %w", spec, err)
		}
		if hasName {
			name = strings.TrimSpace(name)
			if err := validateMountName(name); err != nil {
				return nil, fmt.Errorf("invalid --dir %q: %w", spec, err)
			}
		} else if len(specs) > 1 {
			name = filepath.Base(abs)
			if err := validateMountName(name); err != nil {
				return nil, fmt.Errorf("cannot derive mount name from %q (use name=/path): %w", spec, err)
			}
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate mount name %q (use explicit name=/path)", name)
		}
		seen[name] = struct{}{}
		roots = append(roots, serveRoot{name: name, path: abs})
	}
	return roots, nil
}

func parseServeDirsMap(m map[string]string) ([]serveRoot, error) {
	if len(m) == 0 {
		return nil, fmt.Errorf("at least one directory is required")
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)

	roots := make([]serveRoot, 0, len(names))
	for _, name := range names {
		if err := validateMountName(name); err != nil {
			return nil, fmt.Errorf("config serve.dirs: %w", err)
		}
		rawPath := strings.TrimSpace(m[name])
		if rawPath == "" {
			return nil, fmt.Errorf("config serve.dirs[%q]: empty path", name)
		}
		abs, err := filepath.Abs(rawPath)
		if err != nil {
			return nil, fmt.Errorf("config serve.dirs[%q]: %w", name, err)
		}
		roots = append(roots, serveRoot{name: name, path: abs})
	}
	return roots, nil
}

func formatServeRoots(roots []serveRoot) string {
	parts := make([]string, 0, len(roots))
	for _, r := range roots {
		if r.name == "" {
			parts = append(parts, r.path)
		} else {
			parts = append(parts, r.name+"="+r.path)
		}
	}
	return strings.Join(parts, ", ")
}

func resolveServePath(roots []serveRoot, relSlash string) (string, error) {
	if len(roots) == 1 && roots[0].name == "" {
		return resolveSafePath(roots[0].path, relSlash)
	}
	if relSlash == "" || strings.HasPrefix(relSlash, "/") || strings.Contains(relSlash, "\\") || strings.ContainsRune(relSlash, 0) {
		return "", fmt.Errorf("invalid relative path: %q", relSlash)
	}
	cleaned := path.Clean(relSlash)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path escapes root: %q", relSlash)
	}
	mount, subRel, ok := strings.Cut(cleaned, "/")
	if !ok {
		return "", os.ErrNotExist
	}
	for _, r := range roots {
		if r.name == mount {
			return resolveSafePath(r.path, subRel)
		}
	}
	return "", os.ErrNotExist
}

func walkRoots(roots []serveRoot, fn func(relSlash, fullPath string, info fs.FileInfo) error) error {
	for _, root := range roots {
		err := filepath.WalkDir(root.path, func(fullPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			// Skip symlinks and non-regular files to stay strictly inside root.
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			relOS, err := filepath.Rel(root.path, fullPath)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(relOS)
			if isInternalFile(relSlash) {
				return nil
			}
			if root.name != "" {
				relSlash = root.name + "/" + relSlash
			}
			return fn(relSlash, fullPath, info)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

type manifestBuilder struct {
	root      string
	roots     []serveRoot
	cachePath string
	buildMu   sync.Mutex
	mu        sync.Mutex
	cache     map[string]hashCacheEntry
	inflight  map[string]*hashFlight
	bgMu      sync.Mutex
	bgRunning bool
}

func newManifestBuilder(root string) (*manifestBuilder, error) {
	return newManifestBuilderWithCache(root, "")
}

func newManifestBuilderWithCache(root, cachePath string) (*manifestBuilder, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return newManifestBuilderForRoots([]serveRoot{{path: abs}}, cachePath)
}

func newManifestBuilderForRoots(roots []serveRoot, cachePath string) (*manifestBuilder, error) {
	if len(roots) == 0 {
		return nil, fmt.Errorf("at least one directory is required")
	}
	return &manifestBuilder{
		root:      roots[0].path,
		roots:     roots,
		cachePath: cachePath,
		cache:     loadHashCache(cachePath),
		inflight:  make(map[string]*hashFlight),
	}, nil
}

func (m *manifestBuilder) build() ([]FileEntry, string, error) {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()

	var entries []FileEntry
	seen := make(map[string]struct{})
	hashed := 0
	count := 0

	err := walkRoots(m.roots, func(relSlash, fullPath string, info fs.FileInfo) error {
		size := info.Size()
		mtime := info.ModTime().UnixNano()
		seen[relSlash] = struct{}{}
		count++

		sum, computed, err := m.getOrHashFile(relSlash, fullPath, size, mtime, count)
		if err != nil {
			return fmt.Errorf("hash %s: %w", relSlash, err)
		}
		if computed {
			hashed++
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
	pruned := m.pruneCache(seen)
	if hashed > 0 || pruned > 0 {
		if err := m.saveCache(); err != nil {
			log.Printf("cache: failed to save %s: %v", filepath.Base(m.cachePath), err)
		} else if hashed > 0 {
			log.Printf("finished hashing %d file(s) (%d total, cached to %s)", hashed, len(entries), filepath.Base(m.cachePath))
		}
	}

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

// buildFast scans the served director(ies) and returns the manifest immediately using only
// cached hashes. Any uncached files are returned in pending so they can be hashed
// in the background without blocking client downloads.
func (m *manifestBuilder) buildFast() ([]FileEntry, string, []pendingFile, error) {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()

	var entries []FileEntry
	var pending []pendingFile
	seen := make(map[string]struct{})

	err := walkRoots(m.roots, func(relSlash, fullPath string, info fs.FileInfo) error {
		size := info.Size()
		mtime := info.ModTime().UnixNano()
		seen[relSlash] = struct{}{}

		sum, ok := m.getCachedHash(relSlash, size, mtime)
		if !ok {
			pending = append(pending, pendingFile{
				rel:      relSlash,
				fullPath: fullPath,
				size:     size,
				mtime:    mtime,
			})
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
		return nil, "", nil, err
	}

	if pruned := m.pruneCache(seen); pruned > 0 {
		if err := m.saveCache(); err != nil {
			log.Printf("cache: failed to save %s: %v", filepath.Base(m.cachePath), err)
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	etagHash := newFastHasher()
	for _, e := range entries {
		fmt.Fprintf(etagHash, "%s\x00%d\x00%d\x00%s\n", e.Path, e.Size, e.Mtime, e.Hash)
	}
	etag := `"` + hex.EncodeToString(etagHash.Sum(nil)) + `"`
	return entries, etag, pending, nil
}

func (m *manifestBuilder) ensureBackgroundHash(files []pendingFile) {
	if len(files) == 0 {
		return
	}
	m.bgMu.Lock()
	if m.bgRunning {
		m.bgMu.Unlock()
		return
	}
	m.bgRunning = true
	m.bgMu.Unlock()

	go func() {
		defer func() {
			m.bgMu.Lock()
			m.bgRunning = false
			m.bgMu.Unlock()
		}()
		hashed := 0
		for i, pf := range files {
			_, computed, err := m.getOrHashFile(pf.rel, pf.fullPath, pf.size, pf.mtime, i+1)
			if err != nil {
				continue
			}
			if computed {
				hashed++
				if err := m.saveCache(); err != nil {
					log.Printf("cache: failed to save %s: %v", filepath.Base(m.cachePath), err)
				}
			}
		}
		if hashed > 0 {
			log.Printf("finished hashing %d file(s) (cached to %s)", hashed, filepath.Base(m.cachePath))
		}
	}()
}

func (m *manifestBuilder) getCachedHash(rel string, size, mtime int64) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cache[rel]
	if ok && c.Size == size && c.Mtime == mtime {
		return c.Hash, true
	}
	return "", false
}

// getOrHashFile returns the cached checksum for rel, or computes it once even
// when multiple goroutines request the same file concurrently.
func (m *manifestBuilder) getOrHashFile(rel, fullPath string, size, mtime int64, count int) (string, bool, error) {
	for {
		m.mu.Lock()
		if c, ok := m.cache[rel]; ok && c.Size == size && c.Mtime == mtime {
			m.mu.Unlock()
			return c.Hash, false, nil
		}
		if f, ok := m.inflight[rel]; ok {
			sameVersion := f.size == size && f.mtime == mtime
			m.mu.Unlock()
			<-f.done
			if sameVersion {
				return f.hash, false, f.err
			}
			continue
		}
		f := &hashFlight{
			size:  size,
			mtime: mtime,
			done:  make(chan struct{}),
		}
		m.inflight[rel] = f
		m.mu.Unlock()

		if count > 0 {
			log.Printf("hashing #%d: %s (%s)", count, path.Base(rel), formatBytes(size))
		} else {
			log.Printf("hashing: %s (%s)", path.Base(rel), formatBytes(size))
		}
		sum, err := hashFile(fullPath)
		if err != nil {
			log.Printf("hash error: %s: %v", path.Base(rel), err)
		}

		m.mu.Lock()
		if err == nil {
			m.cache[rel] = hashCacheEntry{Size: size, Mtime: mtime, Hash: sum}
		}
		f.hash = sum
		f.err = err
		delete(m.inflight, rel)
		close(f.done)
		m.mu.Unlock()
		return sum, err == nil, err
	}
}

func (m *manifestBuilder) setCachedHash(rel string, size, mtime int64, sum string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[rel] = hashCacheEntry{Size: size, Mtime: mtime, Hash: sum}
}

func (m *manifestBuilder) pruneCache(seen map[string]struct{}) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	pruned := 0
	for k := range m.cache {
		if _, ok := seen[k]; !ok {
			delete(m.cache, k)
			pruned++
		}
	}
	return pruned
}

func (m *manifestBuilder) saveCache() error {
	if m.cachePath == "" {
		return nil
	}
	m.mu.Lock()
	snapshot := make(map[string]hashCacheEntry, len(m.cache))
	for k, v := range m.cache {
		snapshot[k] = v
	}
	m.mu.Unlock()
	return saveHashCache(m.cachePath, snapshot)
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
