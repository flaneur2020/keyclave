//go:build darwin

package peer

import (
	"bytes"
	"net"
	"path/filepath"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const (
	solLocal     = 0
	localPeerPID = 0x002
	maxPathLen   = 4096
)

var (
	libprocOnce sync.Once
	procPidpath func(pid int32, buf *byte, bufSize uint32) int32
)

func loadProcPidpath() {
	libprocOnce.Do(func() {
		h, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&procPidpath, h, "proc_pidpath")
	})
}

func inspectUnixConn(conn *net.UnixConn) (CallerInfo, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return CallerInfo{}, err
	}

	var xucred *unix.Xucred
	var pid int
	var credErr error
	if err := rawConn.Control(func(fd uintptr) {
		xucred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if p, err := unix.GetsockoptInt(int(fd), solLocal, localPeerPID); err == nil {
			pid = p
		}
	}); err != nil {
		return CallerInfo{}, err
	}
	if credErr != nil {
		return CallerInfo{}, credErr
	}

	var gid uint32
	if xucred.Ngroups > 0 {
		gid = xucred.Groups[0]
	}

	info := CallerInfo{
		PID: pid,
		UID: xucred.Uid,
		GID: gid,
	}
	if pid > 0 {
		info.Executable = lookupDarwinExe(pid)
		if info.Executable != "" {
			info.ProcessChain = []string{filepath.Base(info.Executable)}
		}
	}
	return info, nil
}

func lookupDarwinExe(pid int) string {
	loadProcPidpath()
	if procPidpath == nil {
		return ""
	}
	buf := make([]byte, maxPathLen)
	n := procPidpath(int32(pid), (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)))
	if n <= 0 {
		return ""
	}
	if int(n) > len(buf) {
		n = int32(len(buf))
	}
	return string(bytes.TrimRight(buf[:n], "\x00"))
}
