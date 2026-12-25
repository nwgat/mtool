package main

import (
	"bufio"
	"context"
	"crypto/sha256"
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
	caPath      string
	certPath    string
	keyPath     string
	workers     int
	chunkMB     int
	thresholdMB int
	onConflict  string // overwrite | skip | version
	interval    time.Duration
	push        bool
}

type syncStats struct {
	Downloaded int
	Skipped    int
	Resumed    int
	Bytes      int64
}

type partState struct {
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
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

	tlsCfg, err := newClientTLSConfig(opts.caPath, opts.certPath, opts.keyPath)
	if err != nil {
		return err
	}
	client := newSyncHTTPClient(tlsCfg, opts.workers)

	if err := os.MkdirAll(opts.dir, 0o755); err != nil {
		return fmt.Errorf("create local dir: %w", err)
	}

	log.Printf("connecting to %s -> %s (workers=%d, chunk=%d MiB, interval=%s, push=%v)",
		opts.serverURL, opts.dir, opts.workers, opts.chunkMB, opts.interval, opts.push)

	var lastETag string
	doOnce := func(force bool) error {
		start := time.Now()
		prev := lastETag
		if force {
			prev = ""
		}
		stats, etag, err := syncOnce(ctx, client, opts, prev)
		if err != nil {
			return err
		}
		lastETag = etag
		log.Printf("sync complete in %s: downloaded=%d skipped=%d resumed=%d transferred=%s",
			time.Since(start).Round(10*time.Millisecond), stats.Downloaded, stats.Skipped, stats.Resumed, formatBytes(stats.Bytes))
		return nil
	}

	// Start push event listener before initial sync so changes arriving mid-sync aren't missed.
	var notifyCh chan struct{}
	if opts.push && opts.interval > 0 {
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
		if opts.interval <= 0 {
			return err
		}
		scheduleRetry(err)
	}
	if opts.interval <= 0 {
		return nil
	}

	log.Printf("watching for push notifications (fallback poll every %s)", opts.interval)
	ticker := time.NewTicker(opts.interval)
	defer ticker.Stop()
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
		case <-ticker.C:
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

func syncOnce(ctx context.Context, client *http.Client, opts syncOptions, prevETag string) (syncStats, string, error) {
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

	// Never delete local files. Only download new or modified remote entries.
	var small []FileEntry
	for _, entry := range entries {
		dest, err := resolveSafePath(opts.dir, entry.Path)
		if err != nil {
			return stats, prevETag, fmt.Errorf("unsafe manifest path %q: %w", entry.Path, err)
		}

		action, finalDest, err := decideAction(dest, entry, opts.onConflict)
		if err != nil {
			return stats, prevETag, fmt.Errorf("check %s: %w", entry.Path, err)
		}
		if action == "skip" {
			log.Printf("skip: %s (%s, up to date)", entry.Path, formatBytes(entry.Size))
			stats.Skipped++
			continue
		}

		if entry.Size >= threshold {
			resumed, err := downloadSegmented(ctx, client, opts.serverURL, entry, finalDest, opts.workers, chunkSize)
			if err != nil {
				return stats, prevETag, fmt.Errorf("download %s: %w", entry.Path, err)
			}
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
		if err := downloadSmallBatch(ctx, client, opts, small, &stats); err != nil {
			return stats, prevETag, err
		}
	}

	return stats, etag, nil
}

func downloadSmallBatch(ctx context.Context, client *http.Client, opts syncOptions, entries []FileEntry, stats *syncStats) error {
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
	var wg sync.WaitGroup

	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for entry := range ch {
				dest, err := resolveSafePath(opts.dir, entry.Path)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
				}
				_, finalDest, err := decideAction(dest, entry, opts.onConflict)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
						cancel()
					}
					mu.Unlock()
					return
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
				mu.Lock()
				stats.Downloaded++
				stats.Bytes += entry.Size
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func decideAction(dest string, entry FileEntry, onConflict string) (string, string, error) {
	info, err := os.Stat(dest)
	if os.IsNotExist(err) {
		return "download", dest, nil
	}
	if err != nil {
		return "", "", err
	}
	if info.Size() == entry.Size {
		sum, err := hashFileSHA256(dest)
		if err != nil {
			return "", "", err
		}
		if sum == entry.SHA256 {
			return "skip", dest, nil
		}
	}

	switch onConflict {
	case "skip":
		return "skip", dest, nil
	case "version":
		short := entry.SHA256
		if len(short) > 8 {
			short = short[:8]
		}
		ext := filepath.Ext(dest)
		base := strings.TrimSuffix(dest, ext)
		versioned := base + "." + short + ext
		if vInfo, err := os.Stat(versioned); err == nil && vInfo.Size() == entry.Size {
			if sum, err := hashFileSHA256(versioned); err == nil && sum == entry.SHA256 {
				return "skip", versioned, nil
			}
		}
		return "download", versioned, nil
	default:
		return "download", dest, nil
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
	waitDone := make(chan struct{})
	start := time.Now()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-waitDone:
				return
			case <-ticker.C:
				log.Printf("still waiting for manifest from %s (%s elapsed; server may be hashing files...)", u, time.Since(start).Round(time.Second))
			}
		}
	}()

	resp, err := client.Do(req)
	close(waitDone)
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
	log.Printf("download: %s (%s)", entry.Path, formatBytes(entry.Size))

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

	h := sha256.New()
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
	if entry.SHA256 != "" && got != entry.SHA256 {
		_ = os.Remove(partPath)
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, entry.SHA256)
	}
	if err := finalizePart(partPath, dest, entry.Mtime); err != nil {
		return err
	}
	elapsed := time.Since(startTime)
	log.Printf("done: %s (%s) in %s (%s)", entry.Path, formatBytes(entry.Size), elapsed.Round(10*time.Millisecond), formatSpeed(entry.Size, elapsed))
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

	var doneChunks atomic.Int64
	var downloadedBytes atomic.Int64
	jobs := make(chan int, numChunks)
	for i := range numChunks {
		if !state.Done[i] {
			jobs <- i
		} else {
			doneChunks.Add(1)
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
	if resumed {
		log.Printf("resume: %s (%s, %d/%d chunks already complete, %d workers)",
			entry.Path, formatBytes(entry.Size), doneChunks.Load(), numChunks, workers)
	} else {
		log.Printf("download: %s (%s, segmented: %d chunks x %s, %d workers)",
			entry.Path, formatBytes(entry.Size), numChunks, formatBytes(chunkSize), workers)
	}

	if len(jobs) > 0 {
		dlCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		var startBytes = downloadedBytes.Load()
		progressDone := make(chan struct{})
		go func() {
			defer close(progressDone)
			ticker := time.NewTicker(2 * time.Second)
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
					log.Printf("progress: %s  %s / %s (%.1f%%)  %s  chunks %d/%d",
						entry.Path, formatBytes(cur), formatBytes(entry.Size), pct,
						formatSpeed(cur-startBytes, time.Since(startTime)), doneChunks.Load(), numChunks)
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
					if err := fetchChunk(dlCtx, client, targetURL, entry.SHA256, start, end, f, buf, &downloadedBytes); err != nil {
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
					doneChunks.Add(1)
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

	got, err := hashFileSHA256(partPath)
	if err != nil {
		return resumed, err
	}
	if entry.SHA256 != "" && got != entry.SHA256 {
		_ = os.Remove(partPath)
		_ = os.Remove(statePath)
		return resumed, fmt.Errorf("sha256 mismatch: got %s want %s", got, entry.SHA256)
	}

	if err := finalizePart(partPath, dest, entry.Mtime); err != nil {
		return resumed, err
	}
	_ = os.Remove(statePath)
	elapsed := time.Since(startTime)
	log.Printf("done: %s (%s) in %s (%s)", entry.Path, formatBytes(entry.Size), elapsed.Round(10*time.Millisecond), formatSpeed(entry.Size, elapsed))
	return resumed, nil
}

func fetchChunk(
	ctx context.Context,
	client *http.Client,
	targetURL string,
	sha string,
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
	if sha != "" {
		req.Header.Set("If-Range", `"`+sha+`"`)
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
				st.SHA256 == entry.SHA256 &&
				st.ChunkSize == chunkSize &&
				len(st.Done) == numChunks {
				return &st, true, nil
			}
		}
	}
	st := &partState{
		Size:      entry.Size,
		SHA256:    entry.SHA256,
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
