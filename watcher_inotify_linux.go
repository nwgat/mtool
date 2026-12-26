//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	watchDebounce = 50 * time.Millisecond
	inotifyMask   = syscall.IN_CREATE |
		syscall.IN_MOVED_TO |
		syscall.IN_CLOSE_WRITE |
		syscall.IN_MODIFY |
		syscall.IN_ATTRIB |
		syscall.IN_ONLYDIR |
		syscall.IN_DONT_FOLLOW
)

type dirID struct {
	dev uint64
	ino uint64
}

func statDirID(info fs.FileInfo) (dirID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return dirID{}, false
	}
	return dirID{dev: uint64(st.Dev), ino: st.Ino}, true
}

func markDirTree(roots []serveRoot, marked map[dirID]struct{}, checkNewFiles bool, markAdd func(dirPath string) error) (bool, error) {
	var foundNewFile bool
	for _, root := range roots {
		rootAbs := root.path
		err := filepath.WalkDir(rootAbs, func(fullPath string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				if errors.Is(walkErr, os.ErrNotExist) || errors.Is(walkErr, syscall.ENOTDIR) {
					return nil
				}
				return walkErr
			}
			relOS, err := filepath.Rel(rootAbs, fullPath)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(relOS)
			if d.IsDir() {
				if relSlash == defaultMtoolDir {
					return filepath.SkipDir
				}
				info, err := d.Info()
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						return nil
					}
					return err
				}
				if id, ok := statDirID(info); ok {
					if _, exists := marked[id]; exists {
						return nil
					}
					if err := markAdd(fullPath); err != nil {
						// Fail immediately if the root directory itself cannot be marked
						// so watchRoots can fall back to the next watcher backend.
						if fullPath == rootAbs {
							return err
						}
						if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
							return nil
						}
						return err
					}
					marked[id] = struct{}{}
				} else {
					if err := markAdd(fullPath); err != nil {
						if fullPath == rootAbs {
							return err
						}
						if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
							return nil
						}
						return err
					}
				}
				return nil
			}
			if checkNewFiles && !foundNewFile && !isInternalFile(relSlash) {
				info, err := d.Info()
				if err == nil && info.Mode().IsRegular() {
					foundNewFile = true
				}
			}
			return nil
		})
		if err != nil {
			return foundNewFile, err
		}
	}
	return foundNewFile, nil
}

func startWatchDebouncer(hub *eventHub, stop <-chan struct{}) (trigger func(), wait func()) {
	notifyCh := make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var timer *time.Timer
		var timerC <-chan time.Time
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		for {
			select {
			case <-stop:
				return
			case <-notifyCh:
				if timer == nil {
					timer = time.NewTimer(watchDebounce)
					timerC = timer.C
				}
			case <-timerC:
				timer = nil
				timerC = nil
				n := hub.broadcast(fmt.Sprintf("%d", time.Now().Unix()))
				log.Printf("watch: detected new or updated file(s), notified %d client(s)", n)
			}
		}
	}()
	trigger = func() {
		select {
		case notifyCh <- struct{}{}:
		default:
		}
	}
	return trigger, wg.Wait
}

func trimNullTerm(raw []byte) string {
	for i, b := range raw {
		if b == 0 {
			return string(raw[:i])
		}
	}
	return string(raw)
}

func parseInotifyEvents(data []byte) (changed, rescanDirs bool) {
	offset := 0
	for offset+syscall.SizeofInotifyEvent <= len(data) {
		mask := binary.NativeEndian.Uint32(data[offset+4 : offset+8])
		nameLen := int(binary.NativeEndian.Uint32(data[offset+12 : offset+16]))
		nameStart := offset + syscall.SizeofInotifyEvent
		next := nameStart + nameLen
		if nameLen < 0 || next > len(data) {
			break
		}
		var name string
		if nameLen > 0 {
			name = trimNullTerm(data[nameStart:next])
		}
		offset = next

		if mask&syscall.IN_Q_OVERFLOW != 0 {
			changed = true
			rescanDirs = true
			continue
		}
		if mask&syscall.IN_ISDIR != 0 {
			if mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 && name != defaultMtoolDir {
				rescanDirs = true
				if mask&syscall.IN_MOVED_TO != 0 {
					changed = true
				}
			}
			continue
		}
		if name != "" && isInternalFile(name) {
			continue
		}
		changed = true
	}
	return changed, rescanDirs
}

func watchRootsInotify(roots []serveRoot, hub *eventHub, stop <-chan struct{}) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return err
	}
	markAdd := func(dirPath string) error {
		_, err := syscall.InotifyAddWatch(fd, dirPath, inotifyMask)
		return err
	}
	marked := make(map[dirID]struct{})
	if _, err := markDirTree(roots, marked, false, markAdd); err != nil {
		_ = syscall.Close(fd)
		return err
	}

	f := os.NewFile(uintptr(fd), "inotify")
	if f == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("failed to wrap inotify fd")
	}
	defer f.Close()

	log.Printf("watch: using inotify for %d root(s) (%d dir(s) marked)", len(roots), len(marked))

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stop:
			_ = f.Close()
		case <-done:
		}
	}()

	trigger, wait := startWatchDebouncer(hub, stop)
	defer wait()

	buf := make([]byte, 32*1024)
	for {
		n, err := f.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-stop:
				return nil
			default:
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			log.Printf("watch: inotify read error: %v", err)
			return err
		}
		if n <= 0 {
			continue
		}
		changed, rescanDirs := parseInotifyEvents(buf[:n])
		if rescanDirs {
			foundNew, err := markDirTree(roots, marked, !changed, markAdd)
			if err != nil {
				log.Printf("watch: inotify rescan error: %v", err)
			}
			if foundNew {
				changed = true
			}
		}
		if changed {
			trigger()
		}
	}
}
