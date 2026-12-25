# mtool

Portable, zero-dependency Go tool for **append-only** file syncing over HTTPS with **strict mTLS** (Ed25519 keys inside X.509 certificates) and **segmented resumable downloads**.

- Files deleted on the server are **kept locally** (no delete pass).
- Large files are fetched concurrently in HTTP `Range` segments across **multiple TCP connections** (HTTP/1.1 mode to avoid single-connection HTTP/2 bottlenecks), written to `.incomplete` with resume via `.incomplete.state`.
- Verified with SHA-256 and atomically renamed into place.
- Assumes `https://` and port `21022` by default, with `workers=8` and `chunk-mb=8`.
- **Push notifications:** `mtool serve` watches for new/updated files and notifies connected clients immediately over mTLS SSE (`GET /events`), with `--interval 60m` as a fallback.

## Build (portable static binary)

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o mtool .
```

Cross-compile examples:
```bash
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o mtool-linux-amd64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o mtool-windows-amd64.exe .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -tags=nethttpomithttp2 -ldflags="-s -w -buildid=" -o mtool-darwin-arm64 .
```

## Quickstart

### 1. Generate mTLS certificates (Ed25519)
```bash
./mtool keygen --out ./.mtool/certs --hosts "backup.example.com,10.0.0.5,localhost,127.0.0.1"
```
This creates:
- `ca.crt` / `ca.key` (distribute `ca.crt`; keep `ca.key` offline/private)
- `server.pem` (combined cert + private key — copy to server)
- `client.pem` (combined cert + private key — copy to client)

To issue an extra client certificate later:
```bash
./mtool keygen --out ./.mtool/certs --client-only --client-name laptop
```

### 2. Start the server
Listens on `:21022` and reads `.mtool/certs/ca.crt` + `.mtool/certs/server.pem` by default:
```bash
./mtool serve /data/export
```

### 3. Sync from server to local
Pass just the IP (and optional local dir, defaulting to `.`). Assumes `https://`, port `21022`, `--interval 60m`, `--workers 8`, `--chunk-mb 8`, `.mtool/certs/ca.crt`, and `.mtool/certs/client.pem`:
```bash
./mtool sync 10.0.0.5 /data/local
```

Override the 60-minute default or run once (flags go before positional args):
```bash
./mtool sync --interval 5m 10.0.0.5 /data/local
./mtool sync --interval 0 10.0.0.5 /data/local
```

When a file with the same path changes on the server, choose behavior with `--on-conflict`:
- `overwrite` (default): replace atomically with the new version
- `skip`: keep the existing local file untouched
- `version`: keep the local file and save the new one as `name.<hash8>.ext`

Separate cert/key files are still supported if you pass `--key`.

## Config file (`.mtool/config.json`)

`mtool` automatically loads `./.mtool/config.json` if present (or pass `--config /path/to/config.json`). CLI flags override values from `config.json`.

### Single directory

```json
{
  "serve": {
    "dir": "/data/export",
    "addr": ":21022",
    "ca": ".mtool/certs/ca.crt",
    "cert": ".mtool/certs/server.pem",
    "push": true,
    "watch_interval": "5s"
  },
  "sync": {
    "url": "backup.example.com",
    "dir": "/data/local",
    "ca": ".mtool/certs/ca.crt",
    "cert": ".mtool/certs/client.pem",
    "workers": 8,
    "chunk_mb": 8,
    "threshold_mb": 8,
    "on_conflict": "overwrite",
    "interval": "60m",
    "push": true
  }
}
```

### Multiple directories (mapped mounts)

Use `dirs` instead of `dir` to serve multiple source directories under named mount prefixes and sync each prefix directly to its own local path. Do not set both `dir` and `dirs` in the same block.

**Server** (`.mtool/config.json`):

```json
{
  "serve": {
    "dirs": {
      "media": "/data/source/media",
      "docs": "/data/source/docs",
      "configs": "/data/source/configs"
    },
    "addr": ":21022",
    "ca": ".mtool/certs/ca.crt",
    "cert": ".mtool/certs/server.pem",
    "push": true,
    "watch_interval": "5s"
  }
}
```

**Client** (`.mtool/config.json`):

```json
{
  "sync": {
    "url": "backup.example.com",
    "dirs": {
      "media": "/data/dest/media",
      "docs": "/mnt/archive/docs",
      "configs": "/srv/backups/configs"
    },
    "ca": ".mtool/certs/ca.crt",
    "cert": ".mtool/certs/client.pem",
    "workers": 8,
    "chunk_mb": 8,
    "threshold_mb": 8,
    "on_conflict": "overwrite",
    "interval": "60m",
    "push": true
  }
}
```

Or pass repeatable `--dir name=/path` flags on the CLI:

```bash
./mtool serve --dir media=/data/source/media --dir docs=/data/source/docs
./mtool sync  --dir media=/data/dest/media   --dir docs=/mnt/archive/docs backup.example.com
```

Mount names must match between `serve.dirs` and `sync.dirs`; if a client omits a mount from `sync.dirs`, files under that prefix are skipped.

With `.mtool/config.json` in the working directory, run:
```bash
./mtool serve
./mtool sync
# or in the background:
./mtool serve -d --log mtool-serve.log
./mtool sync -d --log mtool-sync.log
```

