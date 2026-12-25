# AGENTS.md

Guidance for coding agents working in `nwgat/mtool`.

## Overview

`mtool` is a portable, **zero-dependency** Go 1.24 CLI for **append-only** file syncing over HTTPS with **strict mTLS** (Ed25519 keys in X.509 certificates), **segmented resumable HTTP `Range` downloads**, and **SSE push notifications**.

- Default listen port: `:21022`
- Default sync behavior: `https://`, `workers=8`, `chunk-mb=8`, `threshold-mb=8`, `interval=60m`, `on-conflict=overwrite`, `push=true`
- Files deleted on the server are **always kept locally** (no delete pass).
- Built with `-tags=nethttpomithttp2` to stay on HTTP/1.1 so concurrent `Range` requests spread across multiple TCP connections instead of multiplexing over a single HTTP/2 connection.

## Build, Vet, and Test

CI (`.github/workflows/build.yml`) runs these exact checks on `main`, `v*` tags, and pull requests:

```bash
# Vet
go vet -tags=nethttpomithttp2 ./...

# Test (with race detector)
go test -race -tags=nethttpomithttp2 -v ./...

# Build static binary
CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o mtool .

# Cross-compile examples
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o dist/mtool-linux-amd64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o dist/mtool-windows-amd64.exe .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o dist/mtool-darwin-arm64 .
```

Always include `-tags=nethttpomithttp2` when running `go vet`, `go test`, or `go build`.

## Repository Layout

All Go code lives in a single `main` package at the repository root:

- `main.go` — CLI entrypoint and subcommand flag parsing (`keygen`, `serve`, `sync`).
- `config.go` — Optional `config.json` loading (`findConfigFlag`, `loadConfig`); config values act as defaults overridden by explicit CLI flags.
- `certs.go` — Ed25519 CA and leaf certificate generation (`runKeygen`, `--client-only`), combined cert+key PEM handling (with optional separate `--key`), and strict mTLS `tls.Config` builders.
- `daemon.go` / `daemon_unix.go` / `daemon_windows.go` — Background daemonization (`-d`, `--log`). Keep platform-specific changes compatible with both Unix and Windows builds.
- `manifest.go` — `manifestBuilder`, `FileEntry`, SHA-256 hashing, persistent checksum cache, `isInternalFile` filtering, deduplicated concurrent hashing (`hashFlight`), fast/background hashing, and `resolveSafePath` traversal protection.
- `server.go` — HTTP server over strict mTLS (`runServe`), directory watcher, and SSE `eventHub`.
  - `GET /manifest.json` — File manifest with ETag support.
  - `GET /events` — Server-Sent Events stream for push notifications.
  - `GET /files/{path...}` — File download endpoint supporting HTTP `Range`.
  - `GET /healthz` — Health check endpoint.
- `sync.go` — Sync client (`runSync`, `syncOnce`), URL normalization (`normalizeServerURL`), SSE listener (`listenEvents`), conflict handling (`overwrite` / `skip` / `version`), direct small-file batching, segmented resumable downloads (`.incomplete` + `.incomplete.state`), SHA-256 verification, and atomic rename (`finalizePart`).
- `mtool_test.go` — End-to-end and unit tests covering mTLS enforcement, segmented sync & resume, path traversal rejection, keygen, config loading, SSE push notifications, reconnects, and manifest caching/concurrency.
- `Dockerfile` / `docker-compose.yml` — Multi-stage `golang:1.24-alpine` → `scratch` image and Compose profiles (`serve`, `sync`, `keygen`).

## Key Conventions & Invariants

1. **Zero external dependencies:** `go.mod` must remain standard-library only. Do not add third-party modules without explicit approval.
2. **Append-only semantics:** Never introduce code that deletes local files when they are missing from the server manifest.
3. **Security boundaries:**
   - Preserve strict mTLS (client certificate required and verified against CA).
   - Route all file paths through `resolveSafePath` to prevent directory traversal.
   - Keep `isInternalFile` excluding temporary/state/cache files (e.g., `*.incomplete`, `*.incomplete.state`, cache files).
4. **Concurrency & atomicity:**
   - Avoid duplicate concurrent hashing of the same file (preserve `manifestBuilder`'s in-flight deduplication).
   - Write downloads to temporary/partial files, verify SHA-256, and atomically rename into place.
5. **Do not commit generated artifacts:** Keep `mtool`, `mtool.exe`, `dist/`, `certs/`, `*.incomplete*`, and `mtool*-cache.json*` untracked (see `.gitignore`).
6. **Tests & verification:** Add or update tests in `mtool_test.go` for behavior changes, and verify with `go vet` and `go test -race -tags=nethttpomithttp2 ./...` before opening a PR.

## Pull Request Workflow

- Work on a feature branch off `main` (do not push directly to `main`).
- Keep diffs focused and preserve existing behavior/comments unrelated to the task.
- Open a pull request against `main` summarizing the change and verification run.
