# mtool

Portable, zero-dependency Go tool for **append-only** file syncing over HTTPS with **strict mTLS** (Ed25519 keys inside X.509 certificates), **segmented resumable downloads**, and **real-time push notifications**.

## Features

- **Keep deleted files locally:** Sync is strictly server → local and additive (no delete pass).
- **Strict mTLS (Ed25519):** Both server and client authenticate with X.509 Ed25519 certificates (`tls.RequireAndVerifyClientCert`). Server and client certs are stored as single combined `.pem` files.
- **Fast segmented downloads:** Files at or above `--threshold-mb` are downloaded concurrently via HTTP `Range` requests over multiple TCP connections (HTTP/1.1 mode to avoid single-connection HTTP/2 bottlenecks) with a work-stealing chunk queue.
- **Safe & resumable:** In-progress files are written to `<file>.incomplete` (with `<file>.incomplete.state` for segmented resume), verified with SHA-256, atomically renamed into place, and preserve server `mtime`.
- **Push notifications (enabled by default):** `mtool serve` watches for new/updated files and broadcasts updates over mTLS Server-Sent Events (`GET /events`) so connected clients sync immediately, with `--interval 60m` as a fallback.
- **Simple defaults & config:** Assumes `https://` and port `21022`, supports positional arguments, and auto-loads `./config.json` if present.
- **Portable static binary:** Pure Go standard library (`CGO_ENABLED=0`), no external runtime dependencies.

## Quickstart

### 1. Generate mTLS certificates (Ed25519)

Writes to `./certs` by default and always includes `localhost` and `127.0.0.1`:

```bash
./mtool keygen 10.0.0.5
# or multiple hosts:
./mtool keygen backup.example.com 10.0.0.5
```

This creates:
- `ca.crt` / `ca.key` (distribute `ca.crt`; keep `ca.key` private/offline)
- `server.pem` (combined cert + private key — copy to server)
- `client.pem` (combined cert + private key — copy to client)

To issue an extra client certificate later:

```bash
./mtool keygen --client-only laptop
```

### 2. Start the server

Listens on `:21022`, reads `./certs/ca.crt` + `./certs/server.pem`, and enables SSE push notifications by default:

```bash
./mtool serve /data/export
```

### 3. Sync from server to local

Pass just the server IP or hostname (and optional local dir, defaulting to `.`). Assumes `https://`, port `21022`, `--interval 60m`, `--workers 8`, `--chunk-mb 8`, `--push=true`, `./certs/ca.crt`, and `./certs/client.pem`:

```bash
./mtool sync 10.0.0.5 /data/local
```

With Go's `flag` package, optional flags go **before** positional arguments:

```bash
./mtool sync --interval 5m 10.0.0.5 /data/local     # override poll interval
./mtool sync --interval 0 10.0.0.5 /data/local      # run once and exit
./mtool sync --push=false 10.0.0.5 /data/local      # polling only
```

### Conflict handling (`--on-conflict`)

When a file exists locally and differs from the server:
- `overwrite` (default): replace atomically with the new version
- `skip`: keep the existing local file untouched
- `version`: keep the existing local file and save the new one as `name.<hash8>.ext`

## Config file (`config.json`)

`mtool` automatically loads `./config.json` if present, or a custom file via `--config /path/to/config.json`.

Precedence: **built-in defaults < `config.json` < CLI flags / positional args**.

```json
{
  "serve": {
    "dir": "/data/export",
    "addr": ":21022",
    "ca": "./certs/ca.crt",
    "cert": "./certs/server.pem",
    "key": "",
    "push": true,
    "watch_interval": "5s"
  },
  "sync": {
    "url": "10.0.0.5",
    "dir": "/data/local",
    "ca": "./certs/ca.crt",
    "cert": "./certs/client.pem",
    "key": "",
    "workers": 8,
    "chunk_mb": 8,
    "threshold_mb": 8,
    "on_conflict": "overwrite",
    "interval": "60m",
    "push": true
  }
}
```

With `config.json` in the working directory:

```bash
./mtool serve
./mtool sync
```

## CLI Reference

### `mtool keygen [flags] [hosts...]`

| Flag | Default | Description |
|---|---|---|
| `--out` | `./certs` | Output directory for certs and keys |
| `--hosts` | `""` | Comma-separated DNS names/IPs (also accepted as positional args; `localhost` and `127.0.0.1` are always included) |
| `--days` | `3650` | Certificate validity in days |
| `--client-name` | `client` | Output base name (`<name>.pem`) and CN for client cert (also positional with `--client-only`) |
| `--client-only` | `false` | Sign a new client cert using existing `ca.crt`/`ca.key` in `--out` |

### `mtool serve [flags] [dir]`

| Flag | Default | Description |
|---|---|---|
| `--config` | `config.json` | Path to config file |
| `--dir` | `.` | Directory to serve (also accepted as positional arg) |
| `--addr` | `:21022` | Listen address |
| `--ca` | `./certs/ca.crt` | CA cert used to verify clients |
| `--cert` | `./certs/server.pem` | Combined cert+key PEM (or cert file if `--key` is set) |
| `--key` | `""` | Optional separate server private key |
| `--push` | `true` | Enable SSE push notifications for new/changed files |
| `--watch-interval` | `5s` | Directory scan interval for push notifications |

### `mtool sync [flags] <host> [dir]`

| Flag | Default | Description |
|---|---|---|
| `--config` | `config.json` | Path to config file |
| `--url` | `""` | Server IP, hostname, or URL (assumes `https://` and port `21022`) |
| `--dir` | `.` | Local destination directory (also accepted as positional arg) |
| `--ca` | `./certs/ca.crt` | CA cert used to verify server |
| `--cert` | `./certs/client.pem` | Combined cert+key PEM (or cert file if `--key` is set) |
| `--key` | `""` | Optional separate client private key |
| `--workers` | `8` | Concurrent download workers / TCP connections |
| `--chunk-mb` | `8` | Segment size in MB for large files |
| `--threshold-mb` | `8` | Minimum file size in MB to enable segmented download |
| `--on-conflict` | `overwrite` | Action when remote differs from local: `overwrite`, `skip`, or `version` |
| `--interval` | `60m` | Fallback poll interval (`0` runs once and exits) |
| `--push` | `true` | Subscribe to server SSE push notifications for immediate sync |

## Server Endpoints (mTLS required)

| Endpoint | Description |
|---|---|
| `GET /manifest.json` | File list (`path`, `size`, `mtime`, `sha256`) with `(size, mtime)` hash cache and `ETag` / `If-None-Match` |
| `GET /files/{path...}` | File download via `http.ServeContent` (`Range`, `206 Partial Content`, `If-Range` with SHA-256 `ETag`) |
| `GET /events` | Server-Sent Events stream emitting `event: update` on new/changed files (`30s` `: ping` keepalives) |
| `GET /healthz` | Health check (`ok`) |

## Build

```bash
CGO_ENABLED=0 go build -o mtool .
```

Cross-compile:

```bash
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mtool-linux-amd64 .
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o mtool-linux-arm64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mtool-windows-amd64.exe .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o mtool-darwin-arm64 .
```

GitHub Actions (`.github/workflows/build.yml`) runs `go vet`, `go test -race`, and uploads static binaries for Linux, macOS, and Windows (`amd64` and `arm64`) as workflow artifacts.
