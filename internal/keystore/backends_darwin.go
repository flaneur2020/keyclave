//go:build darwin

package keystore

// DefaultPlatformBackends returns the macOS keystore backends in priority order.
func DefaultPlatformBackends(_ string) []KeyBackend {
	return []KeyBackend{
		NewSecureEnclaveBackend(),
		NewMacOSKeychainBackend(),
	}
}
