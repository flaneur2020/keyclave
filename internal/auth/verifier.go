package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/peer"
)

var (
	// ErrDenied indicates the user explicitly rejected the signing prompt.
	ErrDenied = errors.New("signing request denied by user")
	// ErrTimedOut indicates the user did not respond before the verification timeout.
	ErrTimedOut = errors.New("identity verification timed out")
	// ErrNoVerifier indicates no interactive verification mechanism is available.
	ErrNoVerifier = errors.New("no interactive identity verifier is available")
)

// SignContext describes all context shown to the user in a verification popup.
type SignContext struct {
	Key                config.KeyMetadata
	Caller             peer.CallerInfo
	Purpose            string // e.g. "SSH Authentication", "Git Commit/Tag Signing"
	SSHUser            string
	SSHSIGNamespace    string
	IsForwarded        bool
	HostKeyFingerprint string
	RequirePIN         bool
}

// PromptTitle returns a concise dialog title.
func (s SignContext) PromptTitle() string {
	if s.IsForwarded {
		return "Keyclave — Forwarded Agent Request"
	}
	return "Keyclave — Verify Identity"
}

// PromptMessage formats a human-readable explanation for OS popups (Polkit, Touch ID, Pinentry, Modal).
func (s SignContext) PromptMessage() string {
	var parts []string
	if s.IsForwarded {
		parts = append(parts, "WARNING: Remote forwarded SSH agent request!")
	}
	purpose := s.Purpose
	if purpose == "" {
		purpose = "SSH signing"
	}
	if s.SSHUser != "" {
		purpose = fmt.Sprintf("%s (user: %s)", purpose, s.SSHUser)
	}
	parts = append(parts, fmt.Sprintf("Authorize %s with key '%s' (%s)", purpose, s.Key.Name, s.Key.Backend.DisplayName()))
	parts = append(parts, fmt.Sprintf("Requested by: %s", s.Caller.DisplayName()))
	if s.Caller.Cmdline != "" {
		cmd := s.Caller.Cmdline
		if len(cmd) > 120 {
			cmd = cmd[:117] + "..."
		}
		parts = append(parts, fmt.Sprintf("Command: %s", cmd))
	}
	return strings.Join(parts, "\n")
}

// ReasonSingleLine returns a single-line reason suitable for macOS Touch ID / LAContext.
func (s SignContext) ReasonSingleLine() string {
	prefix := ""
	if s.IsForwarded {
		prefix = "[FORWARDED] "
	}
	purpose := s.Purpose
	if purpose == "" {
		purpose = "sign with SSH"
	}
	if s.SSHUser != "" {
		purpose += " as " + s.SSHUser
	}
	return fmt.Sprintf("%s%s using key '%s' requested by %s", prefix, purpose, s.Key.Name, s.Caller.DisplayName())
}

// Result contains the outcome of an identity verification check.
type Result struct {
	Approved bool
	Verifier string
	PIN      []byte
	AuthCtx  any
	Cleanup  func()
}

// Release frees any OS-allocated handles (such as a macOS LAContext).
func (r *Result) Release() {
	if r != nil && r.Cleanup != nil {
		r.Cleanup()
		r.Cleanup = nil
	}
}

// VerifierStatus reports whether a platform verifier is usable.
type VerifierStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Detail    string `json:"detail"`
}

// Verifier validates user presence via an OS-native mechanism.
type Verifier interface {
	Name() string
	Available(ctx context.Context) (bool, string)
	SupportsPIN() bool
	Verify(ctx context.Context, sc SignContext) (*Result, error)
}

// ChainVerifier serializes interactive prompts and falls through available verifiers.
type ChainVerifier struct {
	mu        sync.Mutex
	verifiers []Verifier
	timeout   time.Duration
}

// NewChainVerifier builds a serialized verifier chain with the given prompt timeout.
func NewChainVerifier(timeout time.Duration, verifiers ...Verifier) *ChainVerifier {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &ChainVerifier{
		verifiers: verifiers,
		timeout:   timeout,
	}
}

// SetTimeout updates the per-prompt timeout.
func (c *ChainVerifier) SetTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	c.timeout = d
	c.mu.Unlock()
}

// Statuses returns availability diagnostics for every verifier in the chain.
func (c *ChainVerifier) Statuses(ctx context.Context) []VerifierStatus {
	out := make([]VerifierStatus, 0, len(c.verifiers))
	for _, v := range c.verifiers {
		ok, detail := v.Available(ctx)
		out = append(out, VerifierStatus{
			Name:      v.Name(),
			Available: ok,
			Detail:    detail,
		})
	}
	return out
}

// Verify runs the first available verifier matching the SignContext requirements.
// Concurrent requests are serialized so OS dialogs do not race.
func (c *ChainVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	pctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var lastErr error
	for _, v := range c.verifiers {
		if sc.RequirePIN && !v.SupportsPIN() {
			continue
		}
		if ok, _ := v.Available(pctx); !ok {
			continue
		}
		res, err := v.Verify(pctx, sc)
		if err == nil && res != nil && res.Approved {
			return res, nil
		}
		if errors.Is(err, ErrDenied) {
			return &Result{Approved: false, Verifier: v.Name()}, ErrDenied
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrTimedOut) {
			return &Result{Approved: false, Verifier: v.Name()}, ErrTimedOut
		}
		lastErr = err
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoVerifier
}

// CallbackVerifier wraps a Go function (e.g., GUI modal or test hook) as a Verifier.
type CallbackVerifier struct {
	name        string
	supportsPIN bool
	availableFn func(ctx context.Context) (bool, string)
	verifyFn    func(ctx context.Context, sc SignContext) (*Result, error)
}

// NewCallbackVerifier constructs a CallbackVerifier.
func NewCallbackVerifier(
	name string,
	supportsPIN bool,
	availableFn func(ctx context.Context) (bool, string),
	verifyFn func(ctx context.Context, sc SignContext) (*Result, error),
) *CallbackVerifier {
	return &CallbackVerifier{
		name:        name,
		supportsPIN: supportsPIN,
		availableFn: availableFn,
		verifyFn:    verifyFn,
	}
}

func (v *CallbackVerifier) Name() string      { return v.name }
func (v *CallbackVerifier) SupportsPIN() bool { return v.supportsPIN }

func (v *CallbackVerifier) Available(ctx context.Context) (bool, string) {
	if v.availableFn == nil {
		return true, v.name + " ready"
	}
	return v.availableFn(ctx)
}

func (v *CallbackVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	return v.verifyFn(ctx, sc)
}
