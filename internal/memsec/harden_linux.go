//go:build linux

package memsec

import "golang.org/x/sys/unix"

// HardenProcess disables core dumps via PR_SET_DUMPABLE=0 on Linux.
func HardenProcess() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
