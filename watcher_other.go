//go:build !(linux && (amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64 || s390x))

package main

func watchRootsFanotify(_ []serveRoot, _ *eventHub, _ <-chan struct{}) error {
	return errWatchUnsupported
}
