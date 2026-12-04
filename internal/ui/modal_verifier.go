package ui

import (
	"context"
	"sync"

	"github.com/flaneur2020/keyclave/internal/auth"
)

type modalDecision struct {
	approved bool
	pin      string
}

// PendingPrompt represents an active in-app identity verification request.
type PendingPrompt struct {
	SignContext auth.SignContext
	replyCh     chan modalDecision
}

// ModalVerifier implements auth.Verifier using an in-app mygo modal dialog.
// It serves as an automatic fallback when Polkit is unavailable on Linux or
// when collecting a TPM hardware PIN.
type ModalVerifier struct {
	mu       sync.Mutex
	active   bool
	pending  *PendingPrompt
	onWakeUI func()
}

// NewModalVerifier creates a ModalVerifier. onWakeUI is called when a prompt arrives
// so the GUI window can be shown and invalidated.
func NewModalVerifier(onWakeUI func()) *ModalVerifier {
	return &ModalVerifier{onWakeUI: onWakeUI}
}

// SetActive toggles whether the GUI loop is running and capable of displaying modals.
func (m *ModalVerifier) SetActive(active bool) {
	m.mu.Lock()
	m.active = active
	m.mu.Unlock()
}

// SetWakeCallback sets the callback invoked when a prompt becomes pending.
func (m *ModalVerifier) SetWakeCallback(fn func()) {
	m.mu.Lock()
	m.onWakeUI = fn
	m.mu.Unlock()
}

func (m *ModalVerifier) Name() string      { return "keyclave-modal" }
func (m *ModalVerifier) SupportsPIN() bool { return true }

func (m *ModalVerifier) Available(_ context.Context) (bool, string) {
	m.mu.Lock()
	active := m.active
	m.mu.Unlock()
	if !active {
		return false, "GUI window not running (headless mode)"
	}
	return true, "Keyclave in-app verification modal ready (supports TPM PIN)"
}

func (m *ModalVerifier) Verify(ctx context.Context, sc auth.SignContext) (*auth.Result, error) {
	p := &PendingPrompt{
		SignContext: sc,
		replyCh:     make(chan modalDecision, 1),
	}

	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return nil, auth.ErrNoVerifier
	}
	m.pending = p
	wake := m.onWakeUI
	m.mu.Unlock()

	if wake != nil {
		wake()
	}

	defer func() {
		m.mu.Lock()
		if m.pending == p {
			m.pending = nil
		}
		wake = m.onWakeUI
		m.mu.Unlock()
		if wake != nil {
			wake()
		}
	}()

	select {
	case <-ctx.Done():
		return &auth.Result{Approved: false, Verifier: m.Name()}, auth.ErrTimedOut
	case dec := <-p.replyCh:
		if !dec.approved {
			return &auth.Result{Approved: false, Verifier: m.Name()}, auth.ErrDenied
		}
		var pin []byte
		if dec.pin != "" {
			pin = []byte(dec.pin)
		}
		return &auth.Result{
			Approved: true,
			Verifier: m.Name(),
			PIN:      pin,
		}, nil
	}
}

// Current returns the currently pending prompt, if any.
func (m *ModalVerifier) Current() *PendingPrompt {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending
}

// Respond resolves the active prompt from the UI thread.
func (m *ModalVerifier) Respond(approved bool, pin string) {
	m.mu.Lock()
	p := m.pending
	m.mu.Unlock()
	if p == nil {
		return
	}
	select {
	case p.replyCh <- modalDecision{approved: approved, pin: pin}:
	default:
	}
}
