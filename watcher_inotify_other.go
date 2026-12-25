//go:build !linux

package main

func watchRootsInotify(_ []serveRoot, _ *eventHub, _ <-chan struct{}) error {
	return errWatchUnsupported
}
