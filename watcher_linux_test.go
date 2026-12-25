//go:build linux && (amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64 || s390x)

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFanotifyWatcher(t *testing.T) {
	fd, err := fanotifyInit()
	if err != nil {
		t.Skipf("fanotify unavailable in this environment: %v", err)
	}
	_ = os.NewFile(uintptr(fd), "fanotify").Close()

	root := t.TempDir()
	outside := t.TempDir()
	hub := newEventHub()
	ch := hub.subscribe()
	defer hub.unsubscribe(ch)

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- watchRootsFanotify([]serveRoot{{path: root}}, hub, stop)
	}()

	// Wait briefly for initial mark setup.
	time.Sleep(50 * time.Millisecond)

	drain := func() {
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	}

	expectEvent := func(label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: timed out waiting for fanotify notification", label)
		}
	}

	expectNoEvent := func(label string) {
		t.Helper()
		select {
		case <-ch:
			t.Fatalf("%s: unexpected notification for internal file", label)
		case <-time.After(200 * time.Millisecond):
		}
	}

	// 1. Internal files should be ignored.
	for _, name := range []string{"part.incomplete", "part.incomplete.state", defaultServeCachePath} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("ignored"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	expectNoEvent("internal files")

	// 2. Creating a regular file triggers a notification.
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	expectEvent("create file")
	drain()

	// 3. Moving a file into the watched directory triggers a notification.
	src := filepath.Join(outside, "moved.txt")
	if err := os.WriteFile(src, []byte("moved"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(src, filepath.Join(root, "moved.txt")); err != nil {
		t.Fatal(err)
	}
	expectEvent("move file into root")
	drain()

	// 4. Creating a new subdirectory and writing a file inside it triggers a notification.
	sub := filepath.Join(root, "nested", "dir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "deep.txt"), []byte("deep"), 0o644); err != nil {
		t.Fatal(err)
	}
	expectEvent("create nested file")

	// 5. Closing stop shuts down cleanly.
	close(stop)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watchRootsFanotify returned error on shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for watchRootsFanotify to exit")
	}
}
