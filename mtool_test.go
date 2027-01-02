package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupTestEnv(t *testing.T) (certsDir, srvDir, cliDir string, srv *httptest.Server) {
	t.Helper()
	base := t.TempDir()
	certsDir = filepath.Join(base, "certs")
	srvDir = filepath.Join(base, "server")
	cliDir = filepath.Join(base, "client")

	if err := os.MkdirAll(srvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen(keygenOptions{
		outDir:     certsDir,
		hosts:      "localhost,127.0.0.1",
		days:       30,
		clientName: "client",
	}); err != nil {
		t.Fatalf("keygen: %v", err)
	}

	srvTLS, err := newServerTLSConfig(
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "server.pem"),
		"",
	)
	if err != nil {
		t.Fatalf("server tls: %v", err)
	}
	handler, err := newServerHandler(srvDir)
	if err != nil {
		t.Fatalf("server handler: %v", err)
	}

	srv = httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return certsDir, srvDir, cliDir, srv
}

func TestMTLSRejectsMissingOrUntrustedClientCert(t *testing.T) {
	certsDir, _, _, srv := setupTestEnv(t)

	// Client trusts server CA but sends no client certificate.
	rootCAs, err := loadCertPool(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    rootCAs,
			},
		},
	}
	resp, err := noCertClient.Get(srv.URL + "/manifest.json")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected mTLS error without client cert, got HTTP %d", resp.StatusCode)
	}

	// Client presents a certificate signed by a different CA.
	otherCerts := filepath.Join(t.TempDir(), "other")
	if err := runKeygen(keygenOptions{
		outDir:     otherCerts,
		hosts:      "127.0.0.1",
		days:       1,
		clientName: "rogue",
	}); err != nil {
		t.Fatal(err)
	}
	rogueCert, err := loadX509KeyPair(filepath.Join(otherCerts, "rogue.pem"), "")
	if err != nil {
		t.Fatal(err)
	}
	rogueClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      rootCAs,
				Certificates: []tls.Certificate{rogueCert},
			},
		},
	}
	resp, err = rogueClient.Get(srv.URL + "/manifest.json")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected mTLS error with untrusted client cert, got HTTP %d", resp.StatusCode)
	}
}

func TestSyncSegmentedAndKeepsDeletedLocalFiles(t *testing.T) {
	certsDir, srvDir, cliDir, srv := setupTestEnv(t)

	// Small file in nested subdir.
	smallPath := filepath.Join(srvDir, "notes", "hello.txt")
	if err := os.MkdirAll(filepath.Dir(smallPath), 0o755); err != nil {
		t.Fatal(err)
	}
	smallData := []byte("hello mtool mTLS world\n")
	if err := os.WriteFile(smallPath, smallData, 0o644); err != nil {
		t.Fatal(err)
	}

	// Large file (5 MiB) to exercise segmented Range download with 1 MiB chunks.
	largeData := make([]byte, 5*1024*1024+12345)
	if _, err := rand.Read(largeData); err != nil {
		t.Fatal(err)
	}
	largePath := filepath.Join(srvDir, "blobs", "big.bin")
	if err := os.MkdirAll(filepath.Dir(largePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(largePath, largeData, 0o644); err != nil {
		t.Fatal(err)
	}
	wantMtime := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(largePath, wantMtime, wantMtime); err != nil {
		t.Fatal(err)
	}

	opts := syncOptions{
		serverURL:   srv.URL,
		dir:         cliDir,
		caPath:      filepath.Join(certsDir, "ca.crt"),
		certPath:    filepath.Join(certsDir, "client.pem"),
		workers:     4,
		chunkMB:     1,
		thresholdMB: 2,
		onConflict:  "overwrite",
	}

	if err := runSync(context.Background(), opts); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}

	gotSmall, err := os.ReadFile(filepath.Join(cliDir, "notes", "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSmall, smallData) {
		t.Fatalf("small file content mismatch")
	}

	gotLarge, err := os.ReadFile(filepath.Join(cliDir, "blobs", "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotLarge, largeData) {
		t.Fatalf("large file content mismatch")
	}
	info, err := os.Stat(filepath.Join(cliDir, "blobs", "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(wantMtime) {
		t.Fatalf("mtime not preserved: got %v want %v", info.ModTime(), wantMtime)
	}

	// Delete both files on the server and sync again: local files MUST remain.
	if err := os.Remove(smallPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(largePath); err != nil {
		t.Fatal(err)
	}
	if err := runSync(context.Background(), opts); err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cliDir, "notes", "hello.txt")); err != nil {
		t.Fatalf("expected small file to be kept locally: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cliDir, "blobs", "big.bin")); err != nil {
		t.Fatalf("expected large file to be kept locally: %v", err)
	}
}

func TestResolveSafePathRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	cases := []string{
		"",
		"../etc/passwd",
		"a/../../b",
		"/abs/path",
		`foo\bar`,
		".",
		"..",
	}
	for _, tc := range cases {
		if _, err := resolveSafePath(root, tc); err == nil {
			t.Errorf("expected error for unsafe path %q", tc)
		}
	}
	if got, err := resolveSafePath(root, "sub/file.txt"); err != nil || got != filepath.Join(root, "sub", "file.txt") {
		t.Errorf("unexpected result for safe path: got=%q err=%v", got, err)
	}
}

func TestSegmentedResume(t *testing.T) {
	certsDir, srvDir, cliDir, srv := setupTestEnv(t)

	chunkSize := int64(1024 * 1024)
	data := make([]byte, 3*chunkSize)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(srvDir, "resume.bin")
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := hashFile(src)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}

	// Pre-populate chunk 0 in .incomplete and mark it done in .incomplete.state.
	dest := filepath.Join(cliDir, "resume.bin")
	partPath := dest + ".incomplete"
	statePath := dest + ".incomplete.state"
	f, err := os.Create(partPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(data[:chunkSize], 0); err != nil {
		t.Fatal(err)
	}
	f.Close()

	st := partState{
		Size:      int64(len(data)),
		Hash:      sum,
		ChunkSize: chunkSize,
		Done:      []bool{true, false, false},
	}
	stBytes, _ := json.Marshal(st)
	if err := os.WriteFile(statePath, stBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	tlsCfg, err := newClientTLSConfig(
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "client.pem"),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	client := newSyncHTTPClient(tlsCfg, 4)

	entry := FileEntry{
		Path:  "resume.bin",
		Size:  info.Size(),
		Mtime: info.ModTime().UnixNano(),
		Hash:  sum,
	}
	resumed, err := downloadSegmented(context.Background(), client, srv.URL, entry, dest, 4, chunkSize)
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if !resumed {
		t.Fatalf("expected resumed=true")
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("resumed file mismatch")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected .incomplete.state to be cleaned up")
	}
}

func TestKeygenClientOnly(t *testing.T) {
	certsDir := filepath.Join(t.TempDir(), "certs")
	if err := runKeygen(keygenOptions{outDir: certsDir, hosts: "localhost", days: 10}); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen(keygenOptions{outDir: certsDir, clientOnly: true, clientName: "laptop", days: 10}); err != nil {
		t.Fatal(err)
	}
	caPool, err := loadCertPool(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(certsDir, "laptop.pem")
	tlsCert, err := loadX509KeyPair(pemPath, "")
	if err != nil {
		t.Fatalf("load combined laptop.pem: %v", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: caPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("laptop cert failed verification against CA: %v", err)
	}
}

func TestNormalizeServerURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"10.0.0.5", "https://10.0.0.5:21022"},
		{"10.0.0.5:9000", "https://10.0.0.5:9000"},
		{"backup.example.com", "https://backup.example.com:21022"},
		{"https://backup.example.com", "https://backup.example.com:21022"},
		{"https://backup.example.com:8443/", "https://backup.example.com:8443"},
		{"[::1]", "https://[::1]:21022"},
	}
	for _, tc := range cases {
		got, err := normalizeServerURL(tc.in)
		if err != nil {
			t.Errorf("normalizeServerURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeServerURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if _, err := normalizeServerURL(""); err == nil {
		t.Errorf("expected error for empty URL")
	}
}

func TestPushNotificationTriggersSync(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	srvDir := filepath.Join(base, "server")
	cliDir := filepath.Join(base, "client")

	for _, d := range []string{srvDir, cliDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := runKeygen(keygenOptions{
		outDir:     certsDir,
		hosts:      "localhost,127.0.0.1",
		days:       30,
		clientName: "client",
	}); err != nil {
		t.Fatal(err)
	}

	srvTLS, err := newServerTLSConfig(
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "server.pem"),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	stopWatch := make(chan struct{})
	t.Cleanup(func() { close(stopWatch) })
	handler, err := newServerHandlerWithWatch(srvDir, 100*time.Millisecond, stopWatch)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runSync(ctx, syncOptions{
			serverURL:   srv.URL,
			dir:         cliDir,
			caPath:      filepath.Join(certsDir, "ca.crt"),
			certPath:    filepath.Join(certsDir, "client.pem"),
			workers:     4,
			chunkMB:     1,
			thresholdMB: 2,
			onConflict:  "overwrite",
			// Long poll interval so only SSE push can deliver the new file promptly.
			interval: 10 * time.Minute,
			push:     true,
		})
	}()

	// Wait briefly for the SSE listener to connect before adding a file.
	time.Sleep(250 * time.Millisecond)

	want := []byte("pushed immediately via SSE")
	if err := os.WriteFile(filepath.Join(srvDir, "live.txt"), want, 0o644); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(cliDir, "live.txt")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, err := os.ReadFile(dest)
		if err == nil && bytes.Equal(got, want) {
			cancel()
			<-errCh
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-errCh
	t.Fatalf("timed out waiting for SSE push to sync live.txt")
}

func TestFindConfigFlag(t *testing.T) {
	if p, exp := findConfigFlag([]string{"10.0.0.5"}); p != defaultConfigPath || exp {
		t.Fatalf("expected default config, got %q explicit=%v", p, exp)
	}
	if p, exp := findConfigFlag([]string{"--config", "/tmp/c.json", "10.0.0.5"}); p != "/tmp/c.json" || !exp {
		t.Fatalf("expected explicit --config, got %q explicit=%v", p, exp)
	}
	if p, exp := findConfigFlag([]string{"--config=/tmp/c2.json"}); p != "/tmp/c2.json" || !exp {
		t.Fatalf("expected explicit --config=, got %q explicit=%v", p, exp)
	}
}

func TestLoadConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "config.json")
	if cfg, err := loadConfig(missing, false); err != nil || cfg == nil {
		t.Fatalf("expected missing default config to be skipped, got cfg=%v err=%v", cfg, err)
	}
	if _, err := loadConfig(missing, true); err == nil {
		t.Fatalf("expected missing explicit config to return error")
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{
  "serve": {"dir": "/srv/data", "addr": ":22222", "push": false, "watch_interval": "10s"},
  "sync": {"url": "10.0.0.9", "dir": "/local/data", "workers": 12, "chunk_mb": 16, "interval": "30m", "push": true}
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	if cfg.Serve.Dir != "/srv/data" || cfg.Serve.Addr != ":22222" || cfg.Serve.Push == nil || *cfg.Serve.Push {
		t.Fatalf("unexpected serve config: %+v", cfg.Serve)
	}
	if cfg.Sync.URL != "10.0.0.9" || cfg.Sync.Workers != 12 || cfg.Sync.ChunkMB != 16 || cfg.Sync.Push == nil || !*cfg.Sync.Push {
		t.Fatalf("unexpected sync config: %+v", cfg.Sync)
	}
}

func TestInitialPushForExistingFiles(t *testing.T) {
	certsDir, srvDir, _, srv := setupTestEnv(t)

	// Place a file in the server folder before the client connects.
	if err := os.WriteFile(filepath.Join(srvDir, "existing.txt"), []byte("already here"), 0o644); err != nil {
		t.Fatal(err)
	}

	tlsCfg, err := newClientTLSConfig(
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "client.pem"),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	client := newSyncHTTPClient(tlsCfg, 4)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	notifyCh := make(chan struct{}, 1)
	go func() {
		_, _ = readEventStream(ctx, client, srv.URL+"/events", notifyCh)
	}()

	select {
	case <-notifyCh:
		// Success: server sent initial event: update for existing file(s).
	case <-ctx.Done():
		t.Fatalf("timed out waiting for initial push event for existing folder files")
	}
}

func TestSyncWaitsForServerToReconnect(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	cliDir := filepath.Join(base, "client")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen(keygenOptions{
		outDir:     certsDir,
		hosts:      "localhost,127.0.0.1",
		days:       30,
		clientName: "client",
	}); err != nil {
		t.Fatal(err)
	}

	// Pick a closed local port so initial connection fails.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := "https://" + srv.Listener.Addr().String()
	srv.Listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	err := runSync(ctx, syncOptions{
		serverURL:   deadURL,
		dir:         cliDir,
		caPath:      filepath.Join(certsDir, "ca.crt"),
		certPath:    filepath.Join(certsDir, "client.pem"),
		workers:     2,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
		interval:    10 * time.Minute,
		push:        true,
	})
	if err != context.DeadlineExceeded {
		t.Fatalf("expected sync to keep waiting until context cancel, got: %v", err)
	}
}

func TestManifestCachePersistence(t *testing.T) {
	base := t.TempDir()
	srvDir := filepath.Join(base, "server")
	cachePath := filepath.Join(base, "mtool-cache.json")
	if err := os.MkdirAll(srvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(srvDir, "alpha.bin")
	if err := os.WriteFile(filePath, []byte("cached content"), 0o644); err != nil {
		t.Fatal(err)
	}

	mb1, err := newManifestBuilderWithCache(srvDir, cachePath)
	if err != nil {
		t.Fatal(err)
	}
	entries1, etag1, err := mb1.build()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries1) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries1))
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected cache file to be written: %v", err)
	}

	// Simulate server restart by creating a new manifestBuilder loading the same cache file.
	mb2, err := newManifestBuilderWithCache(srvDir, cachePath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	cachedSum, ok := mb2.getCachedHash("alpha.bin", info.Size(), info.ModTime().UnixNano())
	if !ok || cachedSum != entries1[0].Hash {
		t.Fatalf("expected cached hash %q on restart, got %q (ok=%v)", entries1[0].Hash, cachedSum, ok)
	}
	entries2, etag2, err := mb2.build()
	if err != nil {
		t.Fatal(err)
	}
	if etag1 != etag2 || entries2[0].Hash != entries1[0].Hash {
		t.Fatalf("expected matching manifest after loading cache")
	}

	// Remove the file and verify pruned cache is persisted.
	if err := os.Remove(filePath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mb2.build(); err != nil {
		t.Fatal(err)
	}
	mb3, err := newManifestBuilderWithCache(srvDir, cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mb3.getCachedHash("alpha.bin", info.Size(), info.ModTime().UnixNano()); ok {
		t.Fatalf("expected deleted file to be pruned from disk cache")
	}
}

func TestManifestConcurrentHashOnce(t *testing.T) {
	srvDir := t.TempDir()
	filePath := filepath.Join(srvDir, "big.bin")
	if err := os.WriteFile(filePath, bytes.Repeat([]byte("abcd"), 256*1024), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}

	mb, err := newManifestBuilder(srvDir)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var computedCount atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	hashes := make(chan string, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sum, computed, err := mb.getOrHashFile("big.bin", filePath, info.Size(), info.ModTime().UnixNano(), 1)
			if err != nil {
				errs <- err
				return
			}
			if computed {
				computedCount.Add(1)
			}
			hashes <- sum
		}()
	}
	wg.Wait()
	close(errs)
	close(hashes)

	for err := range errs {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := computedCount.Load(); got != 1 {
		t.Fatalf("expected file to be hashed exactly once, got %d", got)
	}
	var first string
	for h := range hashes {
		if first == "" {
			first = h
		} else if h != first {
			t.Fatalf("mismatched hashes: %q vs %q", first, h)
		}
	}

	// Verify concurrent build() calls return consistent results.
	etags := make(chan string, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, etag, err := mb.build()
			if err != nil {
				errs2 := err
				t.Errorf("build error: %v", errs2)
				return
			}
			etags <- etag
		}()
	}
	wg.Wait()
	close(etags)
	var firstETag string
	for etag := range etags {
		if firstETag == "" {
			firstETag = etag
		} else if etag != firstETag {
			t.Fatalf("mismatched etags: %q vs %q", firstETag, etag)
		}
	}
}

func TestManifestFastAndBackgroundHash(t *testing.T) {
	srvDir := t.TempDir()
	cliDir := t.TempDir()
	content := bytes.Repeat([]byte("fast-start-"), 1024)
	filePath := filepath.Join(srvDir, "movie.bin")
	if err := os.WriteFile(filePath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}

	mb, err := newManifestBuilder(srvDir)
	if err != nil {
		t.Fatal(err)
	}

	entries, _, pending, err := mb.buildFast()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Hash != "" {
		t.Fatalf("expected 1 unhashed entry from buildFast, got %+v", entries)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending file, got %d", len(pending))
	}

	// Client should skip an existing local file with matching size and mtime when hash is empty.
	localFile := filepath.Join(cliDir, "movie.bin")
	if err := os.WriteFile(localFile, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(localFile, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	action, _, _, err := decideAction(localFile, entries[0], "overwrite", nil)
	if err != nil {
		t.Fatal(err)
	}
	if action != "skip" {
		t.Fatalf("expected skip for matching size+mtime with empty hash, got %q", action)
	}

	// Client should download if mtime differs when hash is empty.
	diffEntry := entries[0]
	diffEntry.Mtime += int64(time.Second)
	action, _, _, err = decideAction(localFile, diffEntry, "overwrite", nil)
	if err != nil {
		t.Fatal(err)
	}
	if action != "download" {
		t.Fatalf("expected download for mismatched mtime with empty hash, got %q", action)
	}

	// Version conflict mode should not produce an empty suffix ("movie..bin").
	action, versionDest, _, err := decideAction(localFile, diffEntry, "version", nil)
	if err != nil {
		t.Fatal(err)
	}
	if action != "download" || filepath.Base(versionDest) == "movie..bin" {
		t.Fatalf("unexpected version destination: action=%q dest=%q", action, versionDest)
	}

	// Background hash should populate cache for subsequent buildFast calls.
	mb.ensureBackgroundHash(pending)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		entries2, _, pending2, err := mb.buildFast()
		if err != nil {
			t.Fatal(err)
		}
		if len(pending2) == 0 && entries2[0].Hash != "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for background hashing to populate cache")
}

func TestIsTerminalAndUseInPlaceProgress(t *testing.T) {
	if isTerminal(nil) {
		t.Fatalf("expected nil file not to be a terminal")
	}

	tmp, err := os.CreateTemp(t.TempDir(), "log-*")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if isTerminal(tmp) {
		t.Fatalf("expected regular file not to be a terminal")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(w) {
		t.Fatalf("expected pipe not to be a terminal")
	}

	t.Setenv(daemonEnvKey, "1")
	if useInPlaceProgress() {
		t.Fatalf("expected useInPlaceProgress()=false when daemonized")
	}
}

func TestStatusLine(t *testing.T) {
	origOut := log.Writer()
	origFlags := log.Flags()
	defer func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	}()

	t.Run("in-place replaces download and progress with done", func(t *testing.T) {
		var buf bytes.Buffer
		log.SetOutput(&buf)
		log.SetFlags(0)

		s := &statusLine{w: &buf, inPlace: true}
		startMsg := "download: episode.mkv (3.4 GiB, 8 workers)"
		progMsg := "progress: episode.mkv  1.0 GiB / 3.4 GiB (29.4%)  50.0 MiB/s"
		shortMsg := "progress: episode.mkv  2.0 GiB"
		doneMsg := "done: episode.mkv (3.4 GiB) in 1m5.94s (52.6 MiB/s)"

		s.update(startMsg)
		s.update(progMsg)
		s.update(shortMsg)
		s.done(doneMsg)
		// Calling clear after done must be a no-op.
		afterDone := buf.String()
		s.clear()
		if buf.String() != afterDone {
			t.Fatalf("expected clear() after done() to be a no-op, got %q", buf.String())
		}

		wantPad := strings.Repeat(" ", len(progMsg)-len(shortMsg))
		wantClear := "\r" + strings.Repeat(" ", len(progMsg)) + "\r"
		want := "\r" + startMsg + "\r" + progMsg + "\r" + shortMsg + wantPad + wantClear + doneMsg + "\n"
		if buf.String() != want {
			t.Fatalf("unexpected in-place output:\n got: %q\nwant: %q", buf.String(), want)
		}
	})

	t.Run("non-in-place emits separate log lines", func(t *testing.T) {
		var buf bytes.Buffer
		log.SetOutput(&buf)
		log.SetFlags(0)

		s := &statusLine{w: &buf, inPlace: false}
		s.update("download: episode.mkv (3.4 GiB, 8 workers)")
		s.update("progress: episode.mkv  1.0 GiB / 3.4 GiB (29.4%)  50.0 MiB/s")
		s.done("done: episode.mkv (3.4 GiB) in 1m5.94s (52.6 MiB/s)")

		want := "download: episode.mkv (3.4 GiB, 8 workers)\n" +
			"progress: episode.mkv  1.0 GiB / 3.4 GiB (29.4%)  50.0 MiB/s\n" +
			"done: episode.mkv (3.4 GiB) in 1m5.94s (52.6 MiB/s)\n"
		if buf.String() != want {
			t.Fatalf("unexpected log fallback output:\n got: %q\nwant: %q", buf.String(), want)
		}
	})

	t.Run("in-place handles multibyte filenames before done", func(t *testing.T) {
		var buf bytes.Buffer
		log.SetOutput(&buf)
		log.SetFlags(0)

		s := &statusLine{w: &buf, inPlace: true}
		longMsg := "download: ééé.mkv (3.4 GiB)"
		shortMsg := "progress: ok"
		doneMsg := "done: ééé.mkv (3.4 GiB) in 1s (3.4 GiB/s)"

		s.update(longMsg)
		s.update(shortMsg)
		s.done(doneMsg)

		longRunes := len([]rune(longMsg))
		shortRunes := len([]rune(shortMsg))
		wantPad := strings.Repeat(" ", longRunes-shortRunes)
		wantClear := "\r" + strings.Repeat(" ", longRunes) + "\r"
		want := "\r" + longMsg + "\r" + shortMsg + wantPad + wantClear + doneMsg + "\n"
		if buf.String() != want {
			t.Fatalf("unexpected multibyte in-place output:\n got: %q\nwant: %q", buf.String(), want)
		}
	})
}

func TestSyncOnceOmitsSkipLogs(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	content := []byte("already synced payload")
	if err := os.WriteFile(filepath.Join(src, "old.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "old.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}

	handler, err := newServerHandler(src)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	origOut := log.Writer()
	origFlags := log.Flags()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	}()

	opts := syncOptions{
		serverURL:   srv.URL,
		dir:         dst,
		workers:     2,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
	}
	stats, _, err := syncOnce(t.Context(), srv.Client(), opts, "", nil)
	if err != nil {
		t.Fatalf("syncOnce failed: %v", err)
	}
	if stats.Skipped != 1 {
		t.Fatalf("expected stats.Skipped=1, got %d", stats.Skipped)
	}
	if strings.Contains(buf.String(), "skip: old.bin") {
		t.Fatalf("expected non-dry syncOnce to omit per-file skip log, got:\n%s", buf.String())
	}
}

func TestMtoolDirDefaultsAndInternalFilter(t *testing.T) {
	if defaultConfigPath != ".mtool/config.json" {
		t.Fatalf("expected defaultConfigPath=.mtool/config.json, got %q", defaultConfigPath)
	}
	if defaultCertsDir != ".mtool/certs" {
		t.Fatalf("expected defaultCertsDir=.mtool/certs, got %q", defaultCertsDir)
	}
	for _, p := range []string{".mtool", ".mtool/config.json", ".mtool/certs/ca.key", ".mtool/certs/server.pem"} {
		if !isInternalFile(p) {
			t.Fatalf("expected %q to be treated as internal", p)
		}
	}
	if isInternalFile("movies/clip.mkv") {
		t.Fatalf("expected normal file not to be treated as internal")
	}
}

func TestParseServeDirs(t *testing.T) {
	base := t.TempDir()
	dirA := filepath.Join(base, "anime")
	dirB := filepath.Join(base, "movies")
	dupB := filepath.Join(base, "other", "anime")

	// Single bare path stays unprefixed for backwards compatibility.
	roots, err := parseServeDirSpecs([]string{dirA})
	if err != nil {
		t.Fatalf("parse single bare dir failed: %v", err)
	}
	if len(roots) != 1 || roots[0].name != "" || roots[0].path != dirA {
		t.Fatalf("unexpected single root: %+v", roots)
	}

	// Explicit name=/path keeps prefix even for a single dir.
	roots, err = parseServeDirSpecs([]string{"media=" + dirA})
	if err != nil {
		t.Fatalf("parse single named dir failed: %v", err)
	}
	if len(roots) != 1 || roots[0].name != "media" || roots[0].path != dirA {
		t.Fatalf("unexpected single named root: %+v", roots)
	}

	// Multiple bare paths derive mount names from base directory names.
	roots, err = parseServeDirSpecs([]string{dirA, dirB})
	if err != nil {
		t.Fatalf("parse multiple bare dirs failed: %v", err)
	}
	if len(roots) != 2 || roots[0].name != "anime" || roots[1].name != "movies" {
		t.Fatalf("unexpected multiple bare roots: %+v", roots)
	}

	// Duplicate base names without explicit names must fail.
	if _, err := parseServeDirSpecs([]string{dirA, dupB}); err == nil {
		t.Fatalf("expected duplicate derived mount name to fail")
	}

	// Duplicate explicit mount names must fail.
	if _, err := parseServeDirSpecs([]string{"x=" + dirA, "x=" + dirB}); err == nil {
		t.Fatalf("expected duplicate explicit mount name to fail")
	}

	// Invalid mount names and empty paths must fail.
	for _, spec := range []string{"=" + dirA, "../x=" + dirA, "a/b=" + dirA, "ok="} {
		if _, err := parseServeDirSpecs([]string{spec}); err == nil {
			t.Fatalf("expected invalid spec %q to fail", spec)
		}
	}

	// Map parsing produces sorted roots.
	roots, err = parseServeDirsMap(map[string]string{"movies": dirB, "anime": dirA})
	if err != nil {
		t.Fatalf("parseServeDirsMap failed: %v", err)
	}
	if len(roots) != 2 || roots[0].name != "anime" || roots[1].name != "movies" {
		t.Fatalf("unexpected map roots: %+v", roots)
	}
}

func TestLoadConfigServeDirs(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{
  "serve": {
    "dirs": {
      "anime": "/data/anime",
      "movies": "/data/movies"
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	if len(cfg.Serve.Dirs) != 2 || cfg.Serve.Dirs["anime"] != "/data/anime" || cfg.Serve.Dirs["movies"] != "/data/movies" {
		t.Fatalf("unexpected serve.dirs: %+v", cfg.Serve.Dirs)
	}
}

func TestMultiDirServeAndSync(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	dirA := filepath.Join(base, "dirA")
	dirB := filepath.Join(base, "dirB")
	cliDir := filepath.Join(base, "client")
	for _, d := range []string{certsDir, filepath.Join(dirA, "sub"), dirB, cliDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dataA := []byte("hello from alpha mount")
	dataB := []byte("hello from beta mount")
	if err := os.WriteFile(filepath.Join(dirA, "sub", "a.txt"), dataA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "b.txt"), dataB, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runKeygen(keygenOptions{outDir: certsDir, hosts: "127.0.0.1,localhost", days: 1, clientName: "client"}); err != nil {
		t.Fatalf("runKeygen failed: %v", err)
	}
	srvTLS, err := newServerTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "server.pem"), "")
	if err != nil {
		t.Fatalf("newServerTLSConfig failed: %v", err)
	}
	roots := []serveRoot{
		{name: "alpha", path: dirA},
		{name: "beta", path: dirB},
	}
	handler, err := newServerHandlerForRoots(roots, "", 0, nil)
	if err != nil {
		t.Fatalf("newServerHandlerForRoots failed: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	// Verify resolveServePath rejects traversal and unknown mounts.
	if _, err := resolveServePath(roots, "alpha/../../etc/passwd"); err == nil {
		t.Fatalf("expected traversal path to be rejected")
	}
	if _, err := resolveServePath(roots, "unknown/file.txt"); !os.IsNotExist(err) {
		t.Fatalf("expected ErrNotExist for unknown mount, got %v", err)
	}

	cliTLS, err := newClientTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "client.pem"), "")
	if err != nil {
		t.Fatalf("newClientTLSConfig failed: %v", err)
	}
	client := newSyncHTTPClient(cliTLS, 4)

	// Unknown mount over HTTP should return 404.
	resp, err := client.Get(srv.URL + "/files/unknown/file.txt")
	if err != nil {
		t.Fatalf("GET unknown mount failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown mount, got %d", resp.StatusCode)
	}

	// Sync should mirror both virtual mounts under cliDir.
	opts := syncOptions{
		serverURL:   srv.URL,
		dir:         cliDir,
		workers:     4,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
	}
	stats, _, err := syncOnce(context.Background(), client, opts, "", nil)
	if err != nil {
		t.Fatalf("syncOnce failed: %v", err)
	}
	if stats.Downloaded != 2 {
		t.Fatalf("expected 2 downloaded files, got %+v", stats)
	}
	gotA, err := os.ReadFile(filepath.Join(cliDir, "alpha", "sub", "a.txt"))
	if err != nil || !bytes.Equal(gotA, dataA) {
		t.Fatalf("alpha file mismatch: err=%v got=%q", err, gotA)
	}
	gotB, err := os.ReadFile(filepath.Join(cliDir, "beta", "b.txt"))
	if err != nil || !bytes.Equal(gotB, dataB) {
		t.Fatalf("beta file mismatch: err=%v got=%q", err, gotB)
	}
}

func TestLoadConfigSyncDirs(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{
  "sync": {
    "url": "31.ein.itsby.design",
    "dirs": {
      "anime": "/freki-data/anime",
      "tv": "/data/tv"
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	if len(cfg.Sync.Dirs) != 2 || cfg.Sync.Dirs["anime"] != "/freki-data/anime" || cfg.Sync.Dirs["tv"] != "/data/tv" {
		t.Fatalf("unexpected sync.dirs: %+v", cfg.Sync.Dirs)
	}

	// Specifying both dir and dirs in sync config must be rejected.
	bothPath := filepath.Join(t.TempDir(), "both.json")
	bothRaw := `{"sync": {"url": "127.0.0.1", "dir": "/tmp/a", "dirs": {"tv": "/tmp/tv"}}}`
	if err := os.WriteFile(bothPath, []byte(bothRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdSync([]string{"--config", bothPath}); err == nil {
		t.Fatalf("expected error when both sync.dir and sync.dirs are set")
	}
}

func TestMultiDirSyncMappedDestinations(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	srvA := filepath.Join(base, "srvA")
	srvB := filepath.Join(base, "srvB")
	srvC := filepath.Join(base, "srvC")
	dstA := filepath.Join(base, "dstA")
	dstB := filepath.Join(base, "dstB")
	for _, d := range []string{certsDir, filepath.Join(srvA, "sub"), srvB, srvC, dstA, dstB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dataA := []byte("mapped alpha payload")
	dataB := []byte("mapped beta payload")
	if err := os.WriteFile(filepath.Join(srvA, "sub", "a.txt"), dataA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srvB, "b.txt"), dataB, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srvC, "c.txt"), []byte("unmapped gamma"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runKeygen(keygenOptions{outDir: certsDir, hosts: "127.0.0.1,localhost", days: 1, clientName: "client"}); err != nil {
		t.Fatalf("runKeygen failed: %v", err)
	}
	srvTLS, err := newServerTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "server.pem"), "")
	if err != nil {
		t.Fatalf("newServerTLSConfig failed: %v", err)
	}
	srvRoots := []serveRoot{
		{name: "alpha", path: srvA},
		{name: "beta", path: srvB},
		{name: "gamma", path: srvC},
	}
	handler, err := newServerHandlerForRoots(srvRoots, "", 0, nil)
	if err != nil {
		t.Fatalf("newServerHandlerForRoots failed: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	cliRoots := []serveRoot{
		{name: "alpha", path: dstA},
		{name: "beta", path: dstB},
	}
	// Traversal must be rejected; unmapped mount must be ignored cleanly.
	if _, _, err := resolveSyncDest(cliRoots, "alpha/../../etc/passwd"); err == nil {
		t.Fatalf("expected traversal path to be rejected")
	}
	if _, matched, err := resolveSyncDest(cliRoots, "gamma/c.txt"); err != nil || matched {
		t.Fatalf("expected unmapped mount to return matched=false, err=nil; got matched=%v err=%v", matched, err)
	}
	if _, matched, err := resolveSyncDest(cliRoots, "top-level.txt"); err != nil || matched {
		t.Fatalf("expected top-level file to return matched=false, err=nil; got matched=%v err=%v", matched, err)
	}

	cliTLS, err := newClientTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "client.pem"), "")
	if err != nil {
		t.Fatalf("newClientTLSConfig failed: %v", err)
	}
	client := newSyncHTTPClient(cliTLS, 4)

	opts := syncOptions{
		serverURL:   srv.URL,
		dirs:        cliRoots,
		workers:     4,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
	}
	stats, _, err := syncOnce(context.Background(), client, opts, "", nil)
	if err != nil {
		t.Fatalf("syncOnce failed: %v", err)
	}
	if stats.Downloaded != 2 {
		t.Fatalf("expected 2 downloaded files (gamma skipped), got %+v", stats)
	}
	gotA, err := os.ReadFile(filepath.Join(dstA, "sub", "a.txt"))
	if err != nil || !bytes.Equal(gotA, dataA) {
		t.Fatalf("alpha file mismatch: err=%v got=%q", err, gotA)
	}
	gotB, err := os.ReadFile(filepath.Join(dstB, "b.txt"))
	if err != nil || !bytes.Equal(gotB, dataB) {
		t.Fatalf("beta file mismatch: err=%v got=%q", err, gotB)
	}
	// Ensure mount prefixes were stripped and gamma was not written.
	if _, err := os.Stat(filepath.Join(dstA, "alpha")); !os.IsNotExist(err) {
		t.Fatalf("expected no nested alpha dir under dstA, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dstA, "gamma")); !os.IsNotExist(err) {
		t.Fatalf("expected gamma not written under dstA, err=%v", err)
	}
}

func TestSyncDryRunMakesNoChanges(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	srvDir := filepath.Join(base, "server")
	nonExistentDst := filepath.Join(base, "does-not-exist-yet")
	cachePath := filepath.Join(base, "dry-sync-cache.json")
	for _, d := range []string{certsDir, srvDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	newData := []byte("brand new payload")
	if err := os.WriteFile(filepath.Join(srvDir, "new.txt"), newData, 0o644); err != nil {
		t.Fatal(err)
	}
	sameData := []byte("already synced")
	if err := os.WriteFile(filepath.Join(srvDir, "same.txt"), sameData, 0o644); err != nil {
		t.Fatal(err)
	}
	bigData := bytes.Repeat([]byte("A"), 2*1024*1024)
	if err := os.WriteFile(filepath.Join(srvDir, "big.bin"), bigData, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runKeygen(keygenOptions{outDir: certsDir, hosts: "127.0.0.1,localhost", days: 1, clientName: "client"}); err != nil {
		t.Fatalf("runKeygen failed: %v", err)
	}
	srvTLS, err := newServerTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "server.pem"), "")
	if err != nil {
		t.Fatalf("newServerTLSConfig failed: %v", err)
	}
	handler, err := newServerHandler(srvDir)
	if err != nil {
		t.Fatalf("newServerHandler failed: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	// 1. runSync with dry=true must not create the destination dir or cache file, and must exit immediately even with interval/push set.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = runSync(ctx, syncOptions{
		serverURL:   srv.URL,
		dir:         nonExistentDst,
		caPath:      filepath.Join(certsDir, "ca.crt"),
		certPath:    filepath.Join(certsDir, "client.pem"),
		workers:     4,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
		interval:    time.Hour,
		push:        true,
		dry:         true,
		cachePath:   cachePath,
	})
	if err != nil {
		t.Fatalf("runSync dry-run failed: %v", err)
	}
	if _, err := os.Stat(nonExistentDst); !os.IsNotExist(err) {
		t.Fatalf("expected dry-run not to create destination dir, err=%v", err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected dry-run not to create cache file, err=%v", err)
	}

	// 2. syncOnce with dry=true reports skip, download, and resume counts without modifying disk.
	existingDst := filepath.Join(base, "existing")
	if err := os.MkdirAll(existingDst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existingDst, "same.txt"), sameData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existingDst, "big.bin.incomplete.state"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cliTLS, err := newClientTLSConfig(filepath.Join(certsDir, "ca.crt"), filepath.Join(certsDir, "client.pem"), "")
	if err != nil {
		t.Fatalf("newClientTLSConfig failed: %v", err)
	}
	client := newSyncHTTPClient(cliTLS, 4)

	// Wait briefly for server background hashing to populate hashes so same.txt matches by hash.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, _, _, ferr := fetchManifest(ctx, client, srv.URL, "")
		if ferr != nil {
			t.Fatal(ferr)
		}
		allHashed := len(entries) == 3
		for _, e := range entries {
			if e.Hash == "" {
				allHashed = false
			}
		}
		if allHashed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	localCache, err := newManifestBuilderWithCache(existingDst, cachePath)
	if err != nil {
		t.Fatal(err)
	}
	stats, _, err := syncOnce(ctx, client, syncOptions{
		serverURL:   srv.URL,
		dir:         existingDst,
		workers:     4,
		chunkMB:     1,
		thresholdMB: 1,
		onConflict:  "overwrite",
		dry:         true,
	}, "", localCache)
	if err != nil {
		t.Fatalf("syncOnce dry-run failed: %v", err)
	}
	if stats.Skipped != 1 || stats.Downloaded != 2 || stats.Resumed != 1 {
		t.Fatalf("unexpected dry-run stats: %+v (want skipped=1 downloaded=2 resumed=1)", stats)
	}
	if _, err := os.Stat(filepath.Join(existingDst, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected new.txt not to be created in dry-run, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(existingDst, "big.bin")); !os.IsNotExist(err) {
		t.Fatalf("expected big.bin not to be created in dry-run, err=%v", err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected cache file not to be written in dry-run, err=%v", err)
	}
}

func TestLoadConfigPushOnly(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	raw := `{
  "sync": {"url": "10.0.0.9", "dir": "/local/data", "push_only": true}
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath, true)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	if cfg.Sync.PushOnly == nil || !*cfg.Sync.PushOnly {
		t.Fatalf("expected sync.push_only=true, got %+v", cfg.Sync.PushOnly)
	}
}

func TestPushOnlySyncCatchesUpAndPushesWithoutPolling(t *testing.T) {
	base := t.TempDir()
	certsDir := filepath.Join(base, "certs")
	srvDir := filepath.Join(base, "server")
	cliDir := filepath.Join(base, "client")

	for _, d := range []string{srvDir, cliDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := runKeygen(keygenOptions{
		outDir:     certsDir,
		hosts:      "localhost,127.0.0.1",
		days:       30,
		clientName: "client",
	}); err != nil {
		t.Fatal(err)
	}

	initialWant := []byte("existing before start")
	if err := os.WriteFile(filepath.Join(srvDir, "initial.txt"), initialWant, 0o644); err != nil {
		t.Fatal(err)
	}

	srvTLS, err := newServerTLSConfig(
		filepath.Join(certsDir, "ca.crt"),
		filepath.Join(certsDir, "server.pem"),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	stopWatch := make(chan struct{})
	t.Cleanup(func() { close(stopWatch) })
	baseHandler, err := newServerHandlerWithWatch(srvDir, 100*time.Millisecond, stopWatch)
	if err != nil {
		t.Fatal(err)
	}

	var manifestReqs atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			manifestReqs.Add(1)
		}
		baseHandler.ServeHTTP(w, r)
	})

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runSync(ctx, syncOptions{
			serverURL:   srv.URL,
			dir:         cliDir,
			caPath:      filepath.Join(certsDir, "ca.crt"),
			certPath:    filepath.Join(certsDir, "client.pem"),
			workers:     4,
			chunkMB:     1,
			thresholdMB: 2,
			onConflict:  "overwrite",
			// Very short interval must be ignored in push-only mode.
			interval: 50 * time.Millisecond,
			push:     false,
			pushOnly: true,
		})
	}()

	waitForFile := func(name string, want []byte) {
		t.Helper()
		dest := filepath.Join(cliDir, name)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			got, err := os.ReadFile(dest)
			if err == nil && bytes.Equal(got, want) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		cancel()
		<-errCh
		t.Fatalf("timed out waiting for %s to sync", name)
	}

	// 1. Existing file is caught up immediately on start.
	waitForFile("initial.txt", initialWant)

	// 2. Wait well past multiple 50ms intervals and verify no periodic polling happened.
	time.Sleep(200 * time.Millisecond)
	beforePush := manifestReqs.Load()
	time.Sleep(250 * time.Millisecond)
	afterIdle := manifestReqs.Load()
	if afterIdle != beforePush {
		cancel()
		<-errCh
		t.Fatalf("expected no periodic manifest polling in push-only mode: before=%d after=%d", beforePush, afterIdle)
	}

	// 3. New file added on server is still pushed immediately via SSE.
	pushedWant := []byte("pushed later in push-only mode")
	if err := os.WriteFile(filepath.Join(srvDir, "pushed.txt"), pushedWant, 0o644); err != nil {
		cancel()
		<-errCh
		t.Fatal(err)
	}
	waitForFile("pushed.txt", pushedWant)

	cancel()
	if err := <-errCh; err != context.Canceled {
		t.Fatalf("expected context.Canceled on shutdown, got %v", err)
	}
}

func TestServerErrorLogHidesNonTLSHandshake(t *testing.T) {
	var buf bytes.Buffer
	errLog := newServerErrorLog(&buf)

	errLog.Printf("http: TLS handshake error from 141.136.213.179:40575: tls: first record does not look like a TLS handshake")
	if buf.Len() != 0 {
		t.Fatalf("expected non-TLS handshake error to be hidden, got: %q", buf.String())
	}

	other := "http: TLS handshake error from 10.0.0.1:12345: tls: client didn't provide a certificate"
	errLog.Print(other)
	if !strings.Contains(buf.String(), other) {
		t.Fatalf("expected other TLS handshake error to be logged, got: %q", buf.String())
	}
}

func TestWebUIAndStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello webui"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Disabled by default.
	disabledHandler, err := newServerHandlerWithCache(dir, "", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	disabledSrv := httptest.NewServer(disabledHandler)
	defer disabledSrv.Close()
	if resp, err := http.Get(disabledSrv.URL + "/"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET / with webui disabled status = %d, want 404", resp.StatusCode)
		}
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newServerHandlerForRootsWithWebUI([]serveRoot{{path: absDir}}, "", 0, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Root serves Web UI HTML.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET / Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(string(body), "mtool") {
		t.Fatalf("GET / body missing mtool title")
	}

	// Static assets are served.
	for _, asset := range []string{"/webui/style.css", "/webui/app.js"} {
		resp, err := http.Get(srv.URL + asset)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", asset, resp.StatusCode)
		}
	}

	// Status API returns JSON summary.
	resp, err = http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status status = %d, want 200", resp.StatusCode)
	}
	var status struct {
		Files         int   `json:"files"`
		TotalSize     int64 `json:"totalSize"`
		PendingHashes int   `json:"pendingHashes"`
		PushClients   int   `json:"pushClients"`
		UptimeSeconds int64 `json:"uptimeSeconds"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if status.Files != 1 || status.TotalSize != int64(len("hello webui")) {
		t.Fatalf("unexpected /api/status payload: %+v", status)
	}
}
