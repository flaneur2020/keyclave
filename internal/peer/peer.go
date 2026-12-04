package peer

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

// CallerInfo describes the local OS process connected to an SSHBuddy Unix socket.
type CallerInfo struct {
	PID          int      `json:"pid"`
	UID          uint32   `json:"uid"`
	GID          uint32   `json:"gid"`
	Executable   string   `json:"executable"`
	Cmdline      string   `json:"cmdline"`
	ProcessChain []string `json:"process_chain,omitempty"`
}

// DisplayName returns a concise human-readable caller label for auth popups and logs.
func (c CallerInfo) DisplayName() string {
	exe := filepath.Base(c.Executable)
	if exe == "" || exe == "." || exe == "/" {
		exe = "unknown"
	}
	if len(c.ProcessChain) > 1 {
		return fmt.Sprintf("%s (via %s, PID %d)", exe, strings.Join(c.ProcessChain[1:], " <- "), c.PID)
	}
	if c.PID > 0 {
		return fmt.Sprintf("%s (PID %d)", exe, c.PID)
	}
	return exe
}

// InspectConn extracts credentials and process metadata from a Unix domain socket connection.
func InspectConn(conn net.Conn) (CallerInfo, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return CallerInfo{}, fmt.Errorf("expected *net.UnixConn, got %T", conn)
	}
	return inspectUnixConn(uc)
}
