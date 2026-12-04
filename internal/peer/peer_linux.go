//go:build linux

package peer

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func inspectUnixConn(conn *net.UnixConn) (CallerInfo, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return CallerInfo{}, err
	}

	var ucred *unix.Ucred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return CallerInfo{}, err
	}
	if sockErr != nil {
		return CallerInfo{}, sockErr
	}

	info := CallerInfo{
		PID: int(ucred.Pid),
		UID: ucred.Uid,
		GID: ucred.Gid,
	}
	if info.PID > 0 {
		info.Executable = readProcExe(info.PID)
		info.Cmdline = readProcCmdline(info.PID)
		info.ProcessChain = buildProcessChain(info.PID, 3)
	}
	return info, nil
}

func readProcExe(pid int) string {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err == nil {
		return exe
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err == nil {
		return strings.TrimSpace(string(comm))
	}
	return ""
}

func readProcCmdline(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(data) == 0 {
		return ""
	}
	parts := bytes.Split(bytes.TrimRight(data, "\x00"), []byte{0})
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			args = append(args, string(p))
		}
	}
	return strings.Join(args, " ")
}

func readProcPPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	// Find last ')' in case comm contains spaces or parentheses.
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+2 >= len(data) {
		return 0
	}
	fields := strings.Fields(string(data[idx+2:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

func buildProcessChain(pid int, maxDepth int) []string {
	var chain []string
	cur := pid
	for depth := 0; depth < maxDepth && cur > 1; depth++ {
		exe := filepath.Base(readProcExe(cur))
		if exe == "" || exe == "." || exe == "/" {
			break
		}
		chain = append(chain, exe)
		next := readProcPPID(cur)
		if next <= 1 || next == cur {
			break
		}
		cur = next
	}
	return chain
}
