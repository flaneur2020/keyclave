//go:build darwin

package memsec

import "golang.org/x/sys/unix"

// HardenProcess disables core dumps via RLIMIT_CORE=0 on macOS.
func HardenProcess() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
