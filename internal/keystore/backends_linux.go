//go:build linux

package keystore

// DefaultPlatformBackends returns the Linux keystore backends in priority order.
func DefaultPlatformBackends(keysDir string) []KeyBackend {
	return []KeyBackend{
		NewTPM2NativeBackend(keysDir),
		NewTPM2SealedBackend(keysDir),
		NewSecretServiceBackend(),
	}
}
