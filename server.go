package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultWatchInterval = 5 * time.Second

type serveOptions struct {
	dir           string
	addr          string
	caPath        string
	certPath      string
	keyPath       string
	push          bool
	watchInterval time.Duration
	cachePath     string
}

type eventHub struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
}

func newEventHub() *eventHub {
	return &eventHub{clients: make(map[chan string]struct{})}
}

func (h *eventHub) subscribe() chan string {
	ch := make(chan string, 1)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *eventHub) unsubscribe(ch chan string) {
	h.mu.Lock()
	delete(h.clients, ch)
	h.mu.Unlock()
}

func (h *eventHub) broadcast(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
			// Client already has a pending notification; coalesce.
		}
	}
	return len(h.clients)
}

type fileMeta struct {
	size  int64
	mtime int64
}

func snapshotDir(root string) (map[string]fileMeta, error) {
	snap := make(map[string]fileMeta)
	err := filepath.WalkDir(root, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		relOS, err := filepath.Rel(root, fullPath)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relOS)
		if isInternalFile(relSlash) {
			return nil
		}
		snap[relSlash] = fileMeta{size: info.Size(), mtime: info.ModTime().UnixNano()}
		return nil
	})
	return snap, err
}

func hasNewOrChanged(prev, cur map[string]fileMeta) bool {
	for path, meta := range cur {
		if old, ok := prev[path]; !ok || old != meta {
			return true
		}
	}
	return false
}

func watchDir(root string, interval time.Duration, hub *eventHub, stop <-chan struct{}) {
	prev, err := snapshotDir(root)
	if err != nil {
		log.Printf("watch initial snapshot error: %v", err)
		prev = make(map[string]fileMeta)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			cur, err := snapshotDir(root)
			if err != nil {
				log.Printf("watch snapshot error: %v", err)
				continue
			}
			if hasNewOrChanged(prev, cur) {
				n := hub.broadcast(fmt.Sprintf("%d", time.Now().Unix()))
				log.Printf("watch: detected new or updated file(s), notified %d client(s)", n)
			}
			prev = cur
		}
	}
}

func newServerHandler(dir string) (http.Handler, error) {
	return newServerHandlerWithCache(dir, "", defaultWatchInterval, nil)
}

func newServerHandlerWithWatch(dir string, watchInterval time.Duration, stop <-chan struct{}) (http.Handler, error) {
	return newServerHandlerWithCache(dir, "", watchInterval, stop)
}

func newServerHandlerWithCache(dir, cachePath string, watchInterval time.Duration, stop <-chan struct{}) (http.Handler, error) {
	mb, err := newManifestBuilderWithCache(dir, cachePath)
	if err != nil {
		return nil, err
	}

	hub := newEventHub()
	if watchInterval > 0 {
		go watchDir(mb.root, watchInterval, hub, stop)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /manifest.json", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		log.Printf("%s requested file list", r.RemoteAddr)
		entries, etag, pending, err := mb.buildFast()
		if err != nil {
			log.Printf("file list error for %s: %v", r.RemoteAddr, err)
			http.Error(w, "failed to build manifest: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if len(pending) > 0 {
			mb.ensureBackgroundHash(pending)
		}
		w.Header().Set("ETag", etag)
		if match := r.Header.Get("If-None-Match"); match != "" && match == etag {
			log.Printf("%s file list unchanged (%s)", r.RemoteAddr, time.Since(start).Round(10*time.Millisecond))
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if len(pending) > 0 {
			log.Printf("%s sent file list (%d files, %d pending hash, %s)", r.RemoteAddr, len(entries), len(pending), time.Since(start).Round(10*time.Millisecond))
		} else {
			log.Printf("%s sent file list (%d files, %s)", r.RemoteAddr, len(entries), time.Since(start).Round(10*time.Millisecond))
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(entries); err != nil {
			log.Printf("write file list error for %s: %v", r.RemoteAddr, err)
		}
	})

	// Server-Sent Events stream notifying clients when new or updated files appear.
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		ch := hub.subscribe()
		defer func() {
			hub.unsubscribe(ch)
			log.Printf("push client disconnected: %s", r.RemoteAddr)
		}()
		log.Printf("push client connected: %s", r.RemoteAddr)

		// Flush headers immediately so clients know the stream is established.
		_, _ = fmt.Fprint(w, ": connected\n\n")
		flusher.Flush()

		// Notify newly connected clients if files already exist in the served folder.
		if snap, err := snapshotDir(mb.root); err == nil && len(snap) > 0 {
			log.Printf("push client %s: %d existing file(s) in folder, sending initial update", r.RemoteAddr, len(snap))
			if _, err := fmt.Fprintf(w, "event: update\ndata: %d\n\n", time.Now().Unix()); err != nil {
				return
			}
			flusher.Flush()
		}

		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				if _, err := fmt.Fprintf(w, "event: update\ndata: %s\n\n", msg); err != nil {
					return
				}
				flusher.Flush()
			case <-ping.C:
				if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("GET /files/{path...}", func(w http.ResponseWriter, r *http.Request) {
		rel := r.PathValue("path")
		name := path.Base(rel)
		full, err := resolveSafePath(mb.root, rel)
		if err != nil {
			log.Printf("file bad path from %s: %q: %v", r.RemoteAddr, name, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, err := os.Open(full)
		if err != nil {
			if os.IsNotExist(err) {
				log.Printf("file not found for %s: %s", r.RemoteAddr, name)
				http.NotFound(w, r)
				return
			}
			log.Printf("file open error for %s (%s): %v", r.RemoteAddr, name, err)
			http.Error(w, "open failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil {
			log.Printf("file stat error for %s (%s): %v", r.RemoteAddr, name, err)
			http.Error(w, "stat failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}

		// Provide a stable ETag based on file hash when already cached so segmented downloads can send If-Range.
		// Only block to compute the hash if the client actually sent If-Range and it isn't cached yet.
		if sum, ok := mb.getCachedHash(rel, info.Size(), info.ModTime().UnixNano()); ok {
			w.Header().Set("ETag", `"`+sum+`"`)
		} else if r.Header.Get("If-Range") != "" {
			sum, computed, err := mb.getOrHashFile(rel, full, info.Size(), info.ModTime().UnixNano(), 0)
			if err != nil {
				http.Error(w, "hash failed: "+err.Error(), http.StatusInternalServerError)
				return
			}
			if computed {
				if err := mb.saveCache(); err != nil {
					log.Printf("cache: failed to save %s: %v", mb.cachePath, err)
				}
			}
			w.Header().Set("ETag", `"`+sum+`"`)
		}
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func runServe(opts serveOptions) error {
	tlsCfg, err := newServerTLSConfig(opts.caPath, opts.certPath, opts.keyPath)
	if err != nil {
		return err
	}
	stop := make(chan struct{})
	defer close(stop)

	watchInterval := opts.watchInterval
	if !opts.push {
		watchInterval = 0
	} else if watchInterval == 0 {
		watchInterval = defaultWatchInterval
	}

	handler, err := newServerHandlerWithCache(opts.dir, opts.cachePath, watchInterval, stop)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              opts.addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
	}

	if srv.TLSConfig == nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	log.Printf("mtool serve listening on https://%s (mTLS required, push=%v) serving %s", opts.addr, opts.push, opts.dir)
	// Cert and key are already loaded in tlsCfg.Certificates.
	return srv.ListenAndServeTLS("", "")
}
