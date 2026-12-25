# GEMINI.md

This file provides Gemini-specific instructions for working in `nwgat/mtool`.

For full repository context, architecture, build/test commands, and invariants, follow [AGENTS.md](./AGENTS.md).

## Working Rules

- Keep the repo **zero-dependency** (Go 1.24 standard library only; do not modify `go.mod` with external packages).
- Preserve **append-only** sync semantics (never delete local files removed on the server) and **strict mTLS** (Ed25519 X.509).
- Always pass `-tags=nethttpomithttp2` when running `go vet`, `go test`, or `go build` so HTTP/1.1 multi-connection `Range` behavior matches CI and releases:
  - `go vet -tags=nethttpomithttp2 ./...`
  - `go test -race -tags=nethttpomithttp2 -v ./...`
- Keep platform-specific daemon code (`daemon_unix.go`, `daemon_windows.go`) compatible across Unix and Windows.
- Never commit certificates, private keys, binaries, or cache/incomplete state files listed in `.gitignore`.
- Make minimal, focused edits on a feature branch off `main`, update `mtool_test.go` when behavior changes, and verify before opening a PR.
