# mtool

Portable, zero-dependency Go tool for **append-only** file syncing over HTTPS with **strict mTLS** (Ed25519 keys inside X.509 certificates) and **segmented resumable downloads**.

- Files deleted on the server are **kept locally** (no delete pass).
- Large files are fetched concurrently in HTTP `Range` segments across **multiple TCP connections** (HTTP/1.1 mode to avoid single-connection HTTP/2 bottlenecks), written to `.incomplete` with resume via `.incomplete.state`.
- Verified with SHA-256 and atomically renamed into place.

## Build (portable static binary)

```bash
CGO_ENABLED=0 go build -o mtool .
```

Cross-compile examples:
```bash
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o mtool-linux-amd64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o mtool-windows-amd64.exe .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -o mtool-darwin-arm64 .
```

## Quickstart

### 1. Generate mTLS certificates (Ed25519)
```bash
./mtool keygen --out ./certs --hosts "backup.example.com,10.0.0.5,localhost,127.0.0.1"
```
This creates:
- `ca.crt` / `ca.key` (keep `ca.key` offline/private)
- `server.crt` / `server.key` (copy to server)
- `client.crt` / `client.key` (copy to client)

To issue an extra client certificate later:
```bash
./mtool keygen --out ./certs --client-only --client-name laptop
```

### 2. Start the server
```bash
./mtool serve --dir /data/export --addr :8443 \
  --ca ./certs/ca.crt --cert ./certs/server.crt --key ./certs/server.key
```

### 3. Sync from server to local
One-shot:
```bash
./mtool sync --url https://10.0.0.5:8443 --dir /data/local \
  --ca ./certs/ca.crt --cert ./certs/client.crt --key ./certs/client.key \
  --workers 8 --chunk-mb 8
```

Continuous polling every 5 minutes:
```bash
./mtool sync --url https://10.0.0.5:8443 --dir /data/local \
  --ca ./certs/ca.crt --cert ./certs/client.crt --key ./certs/client.key \
  --interval 5m
```

When a file with the same path changes on the server, choose behavior with `--on-conflict`:
- `overwrite` (default): replace atomically with the new version
- `skip`: keep the existing local file untouched
- `version`: keep the local file and save the new one as `name.<hash8>.ext`
