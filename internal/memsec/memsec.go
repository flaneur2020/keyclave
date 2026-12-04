package memsec

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// Wipe zeroes a byte slice in place and keeps it alive until the loop finishes.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// LockedBuffer holds sensitive key material in memory pinned against swapping where supported.
type LockedBuffer struct {
	data   []byte
	locked bool
}

// NewLockedBuffer copies src into a new buffer and attempts to mlock it.
func NewLockedBuffer(src []byte) *LockedBuffer {
	buf := make([]byte, len(src))
	locked := false
	if len(buf) > 0 {
		if err := unix.Mlock(buf); err == nil {
			locked = true
		}
		copy(buf, src)
	}
	return &LockedBuffer{data: buf, locked: locked}
}

// Bytes returns the underlying slice. Do not retain after Destroy.
func (b *LockedBuffer) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

// Destroy zeroes the buffer and releases any mlock.
func (b *LockedBuffer) Destroy() {
	if b == nil || b.data == nil {
		return
	}
	Wipe(b.data)
	if b.locked {
		_ = unix.Munlock(b.data)
		b.locked = false
	}
	b.data = nil
}
