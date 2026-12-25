package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type serveOptions struct {
	dir      string
	addr     string
	caPath   string
	certPath string
	keyPath  string
}

func newServerHandler(dir string) (http.Handler, error) {
	mb, err := newManifestBuilder(dir)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /manifest.json", func(w http.ResponseWriter, r *http.Request) {
		entries, etag, err := mb.build()
		if err != nil {
			http.Error(w, "failed to build manifest: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", etag)
		if match := r.Header.Get("If-None-Match"); match != "" && match == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(entries); err != nil {
			log.Printf("write manifest error: %v", err)
		}
	})

	mux.HandleFunc("GET /files/{path...}", func(w http.ResponseWriter, r *http.Request) {
		rel := r.PathValue("path")
		full, err := resolveSafePath(mb.root, rel)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, err := os.Open(full)
		if err != nil {
			if os.IsNotExist(err) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "open failed", http.StatusInternalServerError)
			return
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil {
			http.Error(w, "stat failed", http.StatusInternalServerError)
			return
		}
		if !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}

		// Provide a stable ETag based on file hash so segmented downloads can send If-Range.
		sum, ok := mb.getCachedHash(rel, info.Size(), info.ModTime().UnixNano())
		if !ok {
			sum, err = hashFileSHA256(full)
			if err != nil {
				http.Error(w, "hash failed", http.StatusInternalServerError)
				return
			}
			mb.setCachedHash(rel, info.Size(), info.ModTime().UnixNano(), sum)
		}
		w.Header().Set("ETag", `"`+sum+`"`)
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
	handler, err := newServerHandler(opts.dir)
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              opts.addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
	}

	// Disable HTTP/2 only? No, let server negotiate normally; clients that want
	// multi-connection segmented speed can choose HTTP/1.1 themselves.
	if srv.TLSConfig == nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	log.Printf("mtool serve listening on https://%s (mTLS required) serving %s", opts.addr, opts.dir)
	// Cert and key are already loaded in tlsCfg.Certificates.
	return srv.ListenAndServeTLS("", "")
}
