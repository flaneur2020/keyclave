//go:build linux

package auth

import (
	"time"
)

// DefaultPlatformVerifier builds the Linux identity verification chain:
// 1. Polkit (native desktop popup with PAM / fprintd / pam_u2f)
// 2. Direct fprintd fingerprint verification (when Polkit policy is not installed)
// 3. Optional in-app mygo confirmation modal (supports TPM PIN)
// 4. System pinentry fallback (supports TPM PIN & headless/TTY sessions)
func DefaultPlatformVerifier(timeout time.Duration, guiModal Verifier, onFprintPrompt func(SignContext, bool)) *ChainVerifier {
	var chain []Verifier
	chain = append(chain, NewPolkitVerifier())
	chain = append(chain, NewFprintdVerifier(onFprintPrompt))
	if guiModal != nil {
		chain = append(chain, guiModal)
	}
	chain = append(chain, NewPinentryVerifier())
	return NewChainVerifier(timeout, chain...)
}
