package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 5; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func formatSpeed(bytes int64, d time.Duration) string {
	secs := d.Seconds()
	if secs <= 0 {
		return "0 B/s"
	}
	return formatBytes(int64(float64(bytes)/secs)) + "/s"
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	if (fi.Mode() & os.ModeCharDevice) == 0 {
		return false
	}
	return os.Getenv("TERM") != "dumb"
}

func useInPlaceProgress() bool {
	return !isDaemonChild() && isTerminal(os.Stderr)
}

// statusLine tracks a single overwriteable terminal line on w when inPlace is
// true. When inPlace is false, messages are written as regular log lines.
type statusLine struct {
	w       io.Writer
	inPlace bool
	lastLen int
	mu      sync.Mutex
}

func (s *statusLine) update(msg string) {
	if !s.inPlace {
		log.Print(msg)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pad := ""
	if len(msg) < s.lastLen {
		pad = strings.Repeat(" ", s.lastLen-len(msg))
	}
	fmt.Fprintf(s.w, "\r%s%s", msg, pad)
	if len(msg) > s.lastLen {
		s.lastLen = len(msg)
	}
}

func (s *statusLine) clear() {
	if !s.inPlace {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastLen > 0 {
		fmt.Fprintf(s.w, "\r%s\r", strings.Repeat(" ", s.lastLen))
		s.lastLen = 0
	}
}

func (s *statusLine) done(msg string) {
	s.clear()
	log.Print(msg)
}

const defaultPort = "21022"

// normalizeServerURL accepts a bare IP, hostname, host:port, or full URL,
// defaulting to https:// and port 21022 when omitted.
func normalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("--url is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid --url %q: %w", raw, err)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("invalid --url %q: missing host", raw)
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), defaultPort)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

type syncOptions struct {
	serverURL   string
	dir         string
	dirs        []serveRoot
	caPath      string
	certPath    string
	keyPath     string
	workers     int
	chunkMB     int
	thresholdMB int
	onConflict  string // overwrite | skip | version
	interval    time.Duration
	push        bool
	pushOnly    bool
	dry         bool
	cachePath   string
}

type syncStats struct {
	Downloaded int
	Skipped    int
	Resumed    int
	Bytes      int64
}

type partState struct {
	Size      int64  `json:"size"`
	Hash      string `json:"hash"`
	ChunkSize int64  `json:"chunk_size"`
	Done      []bool `json:"done"`
}

func newSyncHTTPClient(tlsCfg *tls.Config, maxConns int) *http.Client {
	if maxConns < 4 {
		maxConns = 4
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        maxConns * 2,
		MaxIdleConnsPerHost: maxConns * 2,
		MaxConnsPerHost:     maxConns * 2,
		// Disable HTTP/2 multiplexing so segmented Range workers use separate TCP connections.
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		IdleConnTimeout:   90 * time.Second,
	}
	return &http.Client{
		Transport: tr,
	}
}

func syncRoots(opts syncOptions) ([]serveRoot, error) {
	if len(opts.dirs) > 0 {
		return opts.dirs, nil
	}
	if opts.dir == "" {
		return nil, fmt.Errorf("at least one local destination directory is required")
	}
	abs, err := filepath.Abs(opts.dir)
	if err != nil {
		return nil, err
	}
	return []serveRoot{{path: abs}}, nil
}

// resolveSyncDest maps a manifest entry path to its local destination path.
// For a single unprefixed root, all entries resolve under that root.
// For named mount mappings, entries under an unmapped prefix return matched=false.
func resolveSyncDest(roots []serveRoot, entryPath string) (dest string, matched bool, err error) {
	if len(roots) == 1 && roots[0].name == "" {
		dest, err = resolveSafePath(roots[0].path, entryPath)
		return dest, err == nil, err
	}
	if entryPath == "" || strings.HasPrefix(entryPath, "/") || strings.Contains(entryPath, "\\") || strings.ContainsRune(entryPath, 0) {
		return "", false, fmt.Errorf("invalid relative path: %q", entryPath)
	}
	cleaned := path.Clean(entryPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false, fmt.Errorf("path escapes root: %q", entryPath)
	}
	mount, subRel, ok := strings.Cut(cleaned, "/")
	if !ok {
		return "", false, nil
	}
	for _, r := range roots {
		if r.name == mount {
			dest, err = resolveSafePath(r.path, subRel)
			return dest, err == nil, err
		}
	}
	return "", false, nil
}

func runSync(ctx context.Context, opts syncOptions) error {
	normalized, err := normalizeServerURL(opts.serverURL)
	if err != nil {
		return err
	}
	opts.serverURL = normalized
	if opts.workers <= 0 {
		opts.workers = 8
	}
	if opts.chunkMB <= 0 {
		opts.chunkMB = 8
	}
	if opts.thresholdMB <= 0 {
		opts.thresholdMB = 8
	}
	if opts.onConflict == "" {
		opts.onConflict = "overwrite"
	}
	switch opts.onConflict {
	case "overwrite", "skip", "version":
	default:
		return fmt.Errorf("invalid --on-conflict %q (use overwrite, skip, or version)", opts.onConflict)
	}

	if opts.dry {
		opts.interval = 0
		opts.push = false
		opts.pushOnly = false
	}
	if opts.pushOnly {
		opts.push = true
		opts.interval = 0
	}

	roots, err := syncRoots(opts)
	if err != nil {
		return err
	}
	opts.dirs = roots

	tlsCfg, err := newClientTLSConfig(opts.caPath, opts.certPath, opts.keyPath)
	if err != nil {
		return err
	}
	client := newSyncHTTPClient(tlsCfg, opts.workers)

	if !opts.dry {
		for _, r := range roots {
			if err := os.MkdirAll(r.path, 0o755); err != nil {
				return fmt.Errorf("create local dir %s: %w", r.path, err)
			}
		}
	}

	if opts.dry {
		log.Printf("dry-run: connecting to %s -> %s (no changes will be made)", opts.serverURL, formatServeRoots(roots))
	} else if opts.pushOnly {
		log.Printf("connecting to %s -> %s (workers=%d, chunk=%d MiB, push-only=true)",
			opts.serverURL, formatServeRoots(roots), opts.workers, opts.chunkMB)
	} else {
		log.Printf("connecting to %s -> %s (workers=%d, chunk=%d MiB, interval=%s, push=%v)",
			opts.serverURL, formatServeRoots(roots), opts.workers, opts.chunkMB, opts.interval, opts.push)
	}

	localCache, err := newManifestBuilderForRoots(roots, opts.cachePath)
	if err != nil {
		return fmt.Errorf("init local cache: %w", err)
	}

	var lastETag string
	doOnce := func(force bool) error {
		start := time.Now()
		prev := lastETag
		if force {
			prev = ""
		}
		stats, etag, err := syncOnce(ctx, client, opts, prev, localCache)
		if err != nil {
			return err
		}
		lastETag = etag
		if opts.dry {
			log.Printf("dry-run complete in %s: would_download=%d skipped=%d would_resume=%d total=%s (no changes made)",
				time.Since(start).Round(10*time.Millisecond), stats.Downloaded, stats.Skipped, stats.Resumed, formatBytes(stats.Bytes))
		} else {
			log.Printf("sync complete in %s: downloaded=%d skipped=%d resumed=%d transferred=%s",
				time.Since(start).Round(10*time.Millisecond), stats.Downloaded, stats.Skipped, stats.Resumed, formatBytes(stats.Bytes))
		}
		return nil
	}

	// Start push event listener before initial sync so changes arriving mid-sync aren't missed.
	var notifyCh chan struct{}
	if opts.push && (opts.interval > 0 || opts.pushOnly) {
		notifyCh = make(chan struct{}, 1)
		go listenEvents(ctx, client, opts.serverURL, notifyCh)
	}

	const initialRetry = 5 * time.Second
	const maxRetry = 30 * time.Second
	retryBackoff := initialRetry
	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	scheduleRetry := func(err error) {
		log.Printf("sync error: %v (waiting to reconnect, retrying in %s)", err, retryBackoff)
		if retryTimer == nil {
			retryTimer = time.NewTimer(retryBackoff)
		} else {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer.Reset(retryBackoff)
		}
		retryCh = retryTimer.C
		retryBackoff *= 2
		if retryBackoff > maxRetry {
			retryBackoff = maxRetry
		}
	}
	clearRetry := func() {
		retryBackoff = initialRetry
		if retryTimer != nil {
			retryTimer.Stop()
		}
		retryCh = nil
	}

	if err := doOnce(true); err != nil {
		if opts.interval <= 0 && !opts.pushOnly {
			return err
		}
		scheduleRetry(err)
	}
	if opts.interval <= 0 && !opts.pushOnly {
		return nil
	}

	var tickCh <-chan time.Time
	if opts.pushOnly {
		log.Printf("watching for push notifications (push-only, no periodic poll)")
	} else {
		log.Printf("watching for push notifications (fallback poll every %s)", opts.interval)
		ticker := time.NewTicker(opts.interval)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	defer func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-notifyCh:
			log.Printf("push received: server reported new or updated files")
			if err := doOnce(true); err != nil {
				scheduleRetry(err)
			} else {
				clearRetry()
			}
		case <-retryCh:
			retryCh = nil
			log.Printf("retrying sync after disconnect")
			if err := doOnce(true); err != nil {
				scheduleRetry(err)
			} else {
				clearRetry()
			}
		case <-tickCh:
			log.Printf("scheduled poll starting")
			if err := doOnce(false); err != nil {
				scheduleRetry(err)
			} else {
				clearRetry()
			}
		}
	}
}

func listenEvents(ctx context.Context, client *http.Client, serverURL string, notifyCh chan<- struct{}) {
	eventsURL := strings.TrimRight(serverURL, "/") + "/events"
	const initialBackoff = 2 * time.Second
	const maxBackoff = 30 * time.Second
	backoff := initialBackoff

	for {
		if ctx.Err() != nil {
			return
		}
		connected, err := readEventStream(ctx, client, eventsURL, notifyCh)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = initialBackoff
		}
		if err != nil {
			log.Printf("push stream disconnected: %v (retrying in %s)", err, backoff)
		} else {
			log.Printf("push stream closed by server (retrying in %s)", backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if !connected {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func readEventStream(ctx context.Context, client *http.Client, eventsURL string, notifyCh chan<- struct{}) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, eventsURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("events HTTP %d", resp.StatusCode)
	}
	log.Printf("push stream connected: %s", eventsURL)

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "event: update" {
			select {
			case notifyCh <- struct{}{}:
			default:
			}
		}
	}
	return true, scanner.Err()
}

func syncOnce(ctx context.Context, client *http.Client, opts syncOptions, prevETag string, localCache *manifestBuilder) (syncStats, string, error) {
	var stats syncStats
	entries, etag, notModified, err := fetchManifest(ctx, client, opts.serverURL, prevETag)
	if err != nil {
		return stats, prevETag, err
	}
	if notModified {
		log.Printf("connected: server manifest unchanged (up to date)")
		return stats, etag, nil
	}

	var totalSize int64
	for _, e := range entries {
		totalSize += e.Size
	}
	log.Printf("connected: %d file(s) on server (%s total)", len(entries), formatBytes(totalSize))

	chunkSize := int64(opts.chunkMB) * 1024 * 1024
	threshold := int64(opts.thresholdMB) * 1024 * 1024
	cacheDirty := false
	saveIfDirty := func() {
		if !opts.dry && cacheDirty && localCache != nil {
			if err := localCache.saveCache(); err != nil {
				log.Printf("cache: failed to save %s: %v", localCache.cachePath, err)
			}
		}
	}
	defer saveIfDirty()

	// Never delete local files. Only download new or modified remote entries.
	roots, err := syncRoots(opts)
	if err != nil {
		return stats, prevETag, err
	}
	opts.dirs = roots

	var small []FileEntry
	for _, entry := range entries {
		dest, matched, err := resolveSyncDest(roots, entry.Path)
		if err != nil {
			return stats, prevETag, fmt.Errorf("unsafe manifest path %q: %w", entry.Path, err)
		}
		if !matched {
			if opts.dry {
				log.Printf("dry-run: ignore: %s (unmapped mount)", entry.Path)
			}
			continue
		}

		action, finalDest, cachedChanged, err := decideAction(dest, entry, opts.onConflict, localCache)
		if err != nil {
			return stats, prevETag, fmt.Errorf("check %s: %w", entry.Path, err)
		}
		if cachedChanged {
			cacheDirty = true
		}
		if action == "skip" {
			if opts.dry {
				log.Printf("dry-run: skip: %s -> %s (%s, up to date)", entry.Path, finalDest, formatBytes(entry.Size))
			} else {
				log.Printf("skip: %s (%s, up to date)", path.Base(entry.Path), formatBytes(entry.Size))
			}
			stats.Skipped++
			continue
		}

		if opts.dry {
			mode := "direct"
			resumed := false
			if entry.Size >= threshold {
				mode = "segmented"
				if _, err := os.Stat(finalDest + ".incomplete.state"); err == nil {
					resumed = true
				}
			}
			verb := "download"
			if resumed {
				verb = "resume"
				stats.Resumed++
			}
			detail := mode
			if finalDest != dest {
				detail += ", versioned"
			}
			log.Printf("dry-run: %s: %s -> %s (%s, %s)", verb, entry.Path, finalDest, formatBytes(entry.Size), detail)
			stats.Downloaded++
			stats.Bytes += entry.Size
			continue
		}

		if entry.Size >= threshold {
			resumed, err := downloadSegmented(ctx, client, opts.serverURL, entry, finalDest, opts.workers, chunkSize)
			if err != nil {
				return stats, prevETag, fmt.Errorf("download %s: %w", entry.Path, err)
			}
			recordLocalHash(localCache, finalDest, entry.Hash)
			cacheDirty = true
			stats.Downloaded++
			stats.Bytes += entry.Size
			if resumed {
				stats.Resumed++
			}
		} else {
			small = append(small, entry)
		}
	}

	if len(small) > 0 {
		changed, err := downloadSmallBatch(ctx, client, opts, small, &stats, localCache)
		if changed {
			cacheDirty = true
		}
		if err != nil {
			return stats, prevETag, err
		}
	}

	return stats, etag, nil
}

func recordLocalHash(localCache *manifestBuilder, fullPath, sum string) {
	if localCache == nil || sum == "" {
		return
	}
	info, err := os.Stat(fullPath)
	if err != nil {
		return
	}
	localCache.setCachedHash(fullPath, info.Size(), info.ModTime().UnixNano(), sum)
}

func downloadSmallBatch(ctx context.Context, client *http.Client, opts syncOptions, entries []FileEntry, stats *syncStats, localCache *manifestBuilder) (bool, error) {
	roots, err := syncRoots(opts)
	if err != nil {
		return false, err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan FileEntry, len(entries))
	for _, e := range entries {
		ch <- e
	}
	close(ch)

	workerCount := opts.workers
	if len(entries) < workerCount {
		workerCount = len(entries)
	}

	var mu sync.Mutex
	var firstErr error
	var cacheDirty bool
	var wg sync.WaitGroup

	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range ch {
				dest, matched, err := resolveSyncDest(roots, entry.Path)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
				if !matched {
					continue
				}
				_, finalDest, cachedChanged, err := decideAction(dest, entry, opts.onConflict, localCache)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
				if cachedChanged {
					mu.Lock()
					cacheDirty = true
					mu.Unlock()
				}
				if err := downloadDirect(ctx, client, opts.serverURL, entry, finalDest); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("download %s: %w", entry.Path, err)
						cancel()
					}
					mu.Unlock()
					return
				}
				recordLocalHash(localCache, finalDest, entry.Hash)
				mu.Lock()
				cacheDirty = true
				stats.Downloaded++
				stats.Bytes += entry.Size
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return cacheDirty, firstErr
}

func decideAction(dest string, entry FileEntry, onConflict string, localCache *manifestBuilder) (string, string, bool, error) {
	cacheDirty := false
	info, err := os.Stat(dest)
	if os.IsNotExist(err) {
		return "download", dest, false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if info.Size() == entry.Size {
		mtime := info.ModTime().UnixNano()
		if entry.Hash == "" {
			if mtime == entry.Mtime {
				return "skip", dest, cacheDirty, nil
			}
		} else {
			var sum string
			var ok bool
			if localCache != nil {
				sum, ok = localCache.getCachedHash(dest, info.Size(), mtime)
			}
			if !ok {
				sum, err = hashFile(dest)
				if err != nil {
					return "", "", false, err
				}
				if localCache != nil {
					localCache.setCachedHash(dest, info.Size(), mtime, sum)
					cacheDirty = true
				}
			}
			if sum == entry.Hash {
				return "skip", dest, cacheDirty, nil
			}
		}
	}

	switch onConflict {
	case "skip":
		return "skip", dest, cacheDirty, nil
	case "version":
		short := entry.Hash
		if len(short) > 8 {
			short = short[:8]
		}
		if short == "" {
			short = fmt.Sprintf("%d", entry.Mtime)
		}
		ext := filepath.Ext(dest)
		base := strings.TrimSuffix(dest, ext)
		versioned := base + "." + short + ext
		if vInfo, err := os.Stat(versioned); err == nil && vInfo.Size() == entry.Size {
			vMtime := vInfo.ModTime().UnixNano()
			if entry.Hash == "" {
				if vMtime == entry.Mtime {
					return "skip", versioned, cacheDirty, nil
				}
			} else {
				var sum string
				var ok bool
				if localCache != nil {
					sum, ok = localCache.getCachedHash(versioned, vInfo.Size(), vMtime)
				}
				if !ok {
					if h, herr := hashFile(versioned); herr == nil {
						sum = h
						if localCache != nil {
							localCache.setCachedHash(versioned, vInfo.Size(), vMtime, sum)
							cacheDirty = true
						}
					}
				}
				if sum == entry.Hash {
					return "skip", versioned, cacheDirty, nil
				}
			}
		}
		return "download", versioned, cacheDirty, nil
	default:
		return "download", dest, cacheDirty, nil
	}
}

func fetchManifest(ctx context.Context, client *http.Client, serverURL, ifNoneMatch string) ([]FileEntry, string, bool, error) {
	u := strings.TrimRight(serverURL, "/") + "/manifest.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", false, err
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	log.Printf("fetching manifest: %s", u)
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("GET %s failed: %w", u, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, ifNoneMatch, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, "", false, fmt.Errorf("manifest %s returned HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var entries []FileEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, "", false, fmt.Errorf("decode manifest from %s: %w", u, err)
	}
	return entries, resp.Header.Get("ETag"), false, nil
}

func fileURL(serverURL, relSlash string) string {
	parts := strings.Split(path.Clean(relSlash), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.TrimRight(serverURL, "/") + "/files/" + strings.Join(parts, "/")
}

func downloadDirect(ctx context.Context, client *http.Client, serverURL string, entry FileEntry, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	startTime := time.Now()
	log.Printf("download: %s (%s)", path.Base(entry.Path), formatBytes(entry.Size))

	partPath := dest + ".incomplete"
	f, err := os.Create(partPath)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL(serverURL, entry.Path), nil)
	if err != nil {
		f.Close()
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		f.Close()
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		f.Close()
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	h := newFastHasher()
	mw := io.MultiWriter(f, h)
	buf := make([]byte, 1024*1024)
	if _, err := io.CopyBuffer(mw, resp.Body, buf); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	got := hex.EncodeToString(h.Sum(nil))
	if entry.Hash != "" && got != entry.Hash {
		_ = os.Remove(partPath)
		return fmt.Errorf("hash mismatch: got %s want %s", got, entry.Hash)
	}
	if err := finalizePart(partPath, dest, entry.Mtime); err != nil {
		return err
	}
	elapsed := time.Since(startTime)
	log.Printf("done: %s (%s) in %s (%s)", path.Base(entry.Path), formatBytes(entry.Size), elapsed.Round(10*time.Millisecond), formatSpeed(entry.Size, elapsed))
	return nil
}

func downloadSegmented(
	ctx context.Context,
	client *http.Client,
	serverURL string,
	entry FileEntry,
	dest string,
	workers int,
	chunkSize int64,
) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return false, err
	}

	partPath := dest + ".incomplete"
	statePath := dest + ".incomplete.state"

	numChunks := int((entry.Size + chunkSize - 1) / chunkSize)
	if numChunks < 1 {
		numChunks = 1
	}

	state, resumed, err := loadOrInitPartState(partPath, statePath, entry, chunkSize, numChunks)
	if err != nil {
		return false, err
	}

	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return resumed, err
	}
	if err := f.Truncate(entry.Size); err != nil {
		f.Close()
		return resumed, err
	}

	var downloadedBytes atomic.Int64
	jobs := make(chan int, numChunks)
	for i := range numChunks {
		if !state.Done[i] {
			jobs <- i
		} else {
			start := int64(i) * chunkSize
			end := start + chunkSize - 1
			if end >= entry.Size {
				end = entry.Size - 1
			}
			downloadedBytes.Add(end - start + 1)
		}
	}
	close(jobs)

	startTime := time.Now()
	name := path.Base(entry.Path)
	inPlace := useInPlaceProgress()
	status := &statusLine{w: os.Stderr, inPlace: inPlace}
	defer status.clear()

	if resumed {
		status.update(fmt.Sprintf("resume: %s (%s, %s done, %d workers)",
			name, formatBytes(entry.Size), formatBytes(downloadedBytes.Load()), workers))
	} else {
		status.update(fmt.Sprintf("download: %s (%s, %d workers)",
			name, formatBytes(entry.Size), workers))
	}

	if len(jobs) > 0 {
		dlCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var startBytes = downloadedBytes.Load()
		progressDone := make(chan struct{})
		go func() {
			defer close(progressDone)
			interval := 2 * time.Second
			if inPlace {
				interval = 500 * time.Millisecond
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-dlCtx.Done():
					return
				case <-ticker.C:
					cur := downloadedBytes.Load()
					pct := 0.0
					if entry.Size > 0 {
						pct = float64(cur) * 100 / float64(entry.Size)
					}
					line := fmt.Sprintf("progress: %s  %s / %s (%.1f%%)  %s",
						name, formatBytes(cur), formatBytes(entry.Size), pct,
						formatSpeed(cur-startBytes, time.Since(startTime)))
					status.update(line)
				}
			}
		}()

		var stateMu sync.Mutex
		var firstErr error
		var wg sync.WaitGroup

		nWorkers := workers
		if len(jobs) < nWorkers {
			nWorkers = len(jobs)
		}
		targetURL := fileURL(serverURL, entry.Path)

		for range nWorkers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 256*1024)
				for idx := range jobs {
					start := int64(idx) * chunkSize
					end := start + chunkSize - 1
					if end >= entry.Size {
						end = entry.Size - 1
					}
					if err := fetchChunk(dlCtx, client, targetURL, entry.Hash, start, end, f, buf, &downloadedBytes); err != nil {
						stateMu.Lock()
						if firstErr == nil {
							firstErr = fmt.Errorf("chunk %d [%d-%d]: %w", idx, start, end, err)
							cancel()
						}
						stateMu.Unlock()
						return
					}
					stateMu.Lock()
					state.Done[idx] = true
					_ = savePartState(statePath, state)
					stateMu.Unlock()
				}
			}()
		}
		wg.Wait()
		cancel()
		<-progressDone

		if firstErr != nil {
			f.Close()
			return resumed, firstErr
		}
	}

	if err := f.Close(); err != nil {
		return resumed, err
	}

	if entry.Hash != "" {
		got, err := hashFile(partPath)
		if err != nil {
			return resumed, err
		}
		if got != entry.Hash {
			_ = os.Remove(partPath)
			_ = os.Remove(statePath)
			return resumed, fmt.Errorf("hash mismatch: got %s want %s", got, entry.Hash)
		}
	}

	if err := finalizePart(partPath, dest, entry.Mtime); err != nil {
		return resumed, err
	}
	_ = os.Remove(statePath)
	elapsed := time.Since(startTime)
	status.done(fmt.Sprintf("done: %s (%s) in %s (%s)", name, formatBytes(entry.Size), elapsed.Round(10*time.Millisecond), formatSpeed(entry.Size, elapsed)))
	return resumed, nil
}

func fetchChunk(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	hashSum string,
	start, end int64,
	f *os.File,
	buf []byte,
	progress *atomic.Int64,
) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	if hashSum != "" {
		req.Header.Set("If-Range", `"`+hashSum+`"`)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("expected HTTP 206 Partial Content, got %d", resp.StatusCode)
	}

	offset := start
	expected := end - start + 1
	var written int64
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			wn, writeErr := f.WriteAt(buf[:n], offset)
			offset += int64(wn)
			written += int64(wn)
			if progress != nil && wn > 0 {
				progress.Add(int64(wn))
			}
			if writeErr != nil {
				return writeErr
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if written != expected {
		return fmt.Errorf("short chunk write: got %d want %d", written, expected)
	}
	return nil
}

func loadOrInitPartState(partPath, statePath string, entry FileEntry, chunkSize int64, numChunks int) (*partState, bool, error) {
	if _, err := os.Stat(partPath); err == nil {
		if raw, err := os.ReadFile(statePath); err == nil {
			var st partState
			if json.Unmarshal(raw, &st) == nil &&
				st.Size == entry.Size &&
				st.Hash == entry.Hash &&
				st.ChunkSize == chunkSize &&
				len(st.Done) == numChunks {
				return &st, true, nil
			}
		}
	}
	st := &partState{
		Size:      entry.Size,
		Hash:      entry.Hash,
		ChunkSize: chunkSize,
		Done:      make([]bool, numChunks),
	}
	if err := savePartState(statePath, st); err != nil {
		return nil, false, err
	}
	return st, false, nil
}

func savePartState(statePath string, st *partState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, statePath)
}

func finalizePart(partPath, dest string, mtimeNano int64) error {
	if err := os.Rename(partPath, dest); err != nil {
		return err
	}
	if mtimeNano > 0 {
		t := time.Unix(0, mtimeNano)
		_ = os.Chtimes(dest, t, t)
	}
	return nil
}
