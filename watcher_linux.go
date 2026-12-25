//go:build linux && (amd64 || arm64 || loong64 || ppc64 || ppc64le || riscv64 || s390x)

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	// fanotify_init flags
	fanCloexec        = 0x00000001
	fanNonblock       = 0x00000002
	fanClassNotif     = 0x00000000
	fanReportDirFID   = 0x00000400
	fanReportName     = 0x00000800
	fanReportDFIDName = fanReportDirFID | fanReportName

	// fanotify_mark flags
	fanMarkAdd        = 0x00000001
	fanMarkDontFollow = 0x00000004
	fanMarkOnlyDir    = 0x00000008

	// fanotify event mask bits
	fanModify       = 0x00000002
	fanAttrib       = 0x00000004
	fanCloseWrite   = 0x00000008
	fanMovedTo      = 0x00000080
	fanCreate       = 0x00000100
	fanQOverflow    = 0x00004000
	fanEventOnChild = 0x08000000
	fanOnDir        = 0x40000000
	fanWatchMask    = fanCreate | fanMovedTo | fanCloseWrite | fanModify | fanAttrib | fanOnDir | fanEventOnChild

	// fanotify metadata / info record constants
	fanotifyMetadataVersion  = 3
	fanEventMetadataLen      = 24
	fanEventInfoTypeDFIDName = 2
	fanInfoHeaderLen         = 4
	fanInfoFIDPrefixLen      = 20 // header(4) + fsid(8) + handle_bytes(4) + handle_type(4)
	atFDCWD                  = -100
)

// fanotifyInit creates a notification-only fanotify group that works without
// root/CAP_SYS_ADMIN on Linux 5.17+ when paired with inode marks:
//   - FAN_CLASS_NOTIF + FAN_REPORT_DFID_NAME avoids returning event fds
//   - omits privileged flags (FAN_UNLIMITED_QUEUE, FAN_UNLIMITED_MARKS,
//     FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM)
//
// On older kernels (<5.17) or restricted environments, it returns EPERM and
// watchRoots switches to inotify (then polling if inotify is unavailable).
func fanotifyInit() (int, error) {
	flags := uintptr(fanClassNotif | fanCloexec | fanNonblock | fanReportDFIDName)
	eventFFlags := uintptr(syscall.O_RDONLY)
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, flags, eventFFlags, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func fanotifyMarkAdd(fd int, path string, mask uint64) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	flags := uintptr(fanMarkAdd | fanMarkOnlyDir | fanMarkDontFollow)
	atfd := atFDCWD
	dirfd := uintptr(atfd)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_FANOTIFY_MARK,
		uintptr(fd),
		flags,
		uintptr(mask),
		dirfd,
		uintptr(unsafe.Pointer(p)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// extractDFIDName parses the filename from a FAN_EVENT_INFO_TYPE_DFID_NAME record
// following a fanotify_event_metadata header.
func extractDFIDName(info []byte) string {
	offset := 0
	for offset+fanInfoHeaderLen <= len(info) {
		infoType := info[offset]
		infoLen := int(binary.NativeEndian.Uint16(info[offset+2 : offset+4]))
		if infoLen < fanInfoHeaderLen || offset+infoLen > len(info) {
			break
		}
		if infoType == fanEventInfoTypeDFIDName && infoLen > fanInfoFIDPrefixLen {
			handleBytes := int(binary.NativeEndian.Uint32(info[offset+12 : offset+16]))
			nameStart := offset + fanInfoFIDPrefixLen + handleBytes
			recEnd := offset + infoLen
			if nameStart < recEnd {
				return trimNullTerm(info[nameStart:recEnd])
			}
		}
		offset += infoLen
	}
	return ""
}

func parseFanotifyEvents(data []byte) (changed, rescanDirs bool) {
	for len(data) >= fanEventMetadataLen {
		eventLen := int(binary.NativeEndian.Uint32(data[0:4]))
		if eventLen < fanEventMetadataLen || eventLen > len(data) {
			break
		}
		vers := data[4]
		metaLen := int(binary.NativeEndian.Uint16(data[6:8]))
		mask := binary.NativeEndian.Uint64(data[8:16])
		fd := int32(binary.NativeEndian.Uint32(data[16:20]))
		if fd >= 0 {
			_ = syscall.Close(int(fd))
		}
		rec := data[:eventLen]
		data = data[eventLen:]

		if vers != fanotifyMetadataVersion {
			continue
		}
		if mask&fanQOverflow != 0 {
			changed = true
			rescanDirs = true
			continue
		}

		var name string
		if metaLen >= fanEventMetadataLen && metaLen < len(rec) {
			name = extractDFIDName(rec[metaLen:])
		}

		if mask&fanOnDir != 0 {
			if mask&(fanCreate|fanMovedTo) != 0 {
				if name != defaultMtoolDir {
					rescanDirs = true
					if mask&fanMovedTo != 0 {
						changed = true
					}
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

func watchRootsFanotify(roots []serveRoot, hub *eventHub, stop <-chan struct{}) error {
	fd, err := fanotifyInit()
	if err != nil {
		return err
	}
	markAdd := func(dirPath string) error {
		return fanotifyMarkAdd(fd, dirPath, fanWatchMask)
	}
	marked := make(map[dirID]struct{})
	if _, err := markDirTree(roots, marked, false, markAdd); err != nil {
		_ = syscall.Close(fd)
		return err
	}

	f := os.NewFile(uintptr(fd), "fanotify")
	if f == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("failed to wrap fanotify fd")
	}
	defer f.Close()

	log.Printf("watch: using fanotify for %d root(s) (%d dir(s) marked)", len(roots), len(marked))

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
			log.Printf("watch: fanotify read error: %v", err)
			return err
		}
		if n <= 0 {
			continue
		}
		changed, rescanDirs := parseFanotifyEvents(buf[:n])
		if rescanDirs {
			foundNew, err := markDirTree(roots, marked, !changed, markAdd)
			if err != nil {
				log.Printf("watch: fanotify rescan error: %v", err)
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
