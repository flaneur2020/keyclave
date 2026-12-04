package ui

import (
	"context"
	"testing"
	"time"

	mygoui "github.com/egoist/mygo/ui"

	"github.com/sshbuddy/sshbuddy/internal/app"
	"github.com/sshbuddy/sshbuddy/internal/auth"
	"github.com/sshbuddy/sshbuddy/internal/config"
	"github.com/sshbuddy/sshbuddy/internal/keystore"
	"github.com/sshbuddy/sshbuddy/internal/paths"
	"github.com/sshbuddy/sshbuddy/internal/peer"
)

func TestAppUIHeadlessNavigationClipboardAndModalVerifier(t *testing.T) {
	ctx := context.Background()
	p := paths.NewFromBase(t.TempDir())

	modal := NewModalVerifier(nil)
	modal.SetActive(true)

	svc, err := app.NewService(app.Options{
		Paths:    p,
		Backends: []keystore.KeyBackend{keystore.NewMemoryBackend()},
		Verifier: auth.NewChainVerifier(5*time.Second, modal),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	meta, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "laptop-tpm",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoEd25519,
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	appUI := NewAppUI(svc, modal)
	tester := mygoui.NewTester(appUI.View, 1080, 720)
	tester.Frame()

	// 1. Keys view displays our key.
	if !tester.HasText("laptop-tpm") {
		t.Fatalf("expected Keys view to render 'laptop-tpm', texts=%v", tester.Texts())
	}

	// 2. Clicking Copy PubKey copies the exact authorized key to clipboard.
	if err := tester.Click("Copy PubKey"); err != nil {
		t.Fatalf("Click Copy PubKey: %v", err)
	}
	if got := tester.Clipboard(); got != meta.PublicKey {
		t.Fatalf("clipboard = %q, want %q", got, meta.PublicKey)
	}

	// 3. Navigate across all sidebar sections.
	for _, nav := range []struct {
		label      string
		expectText string
	}{
		{"SSH Hosts & Config", "SSH Hosts & ~/.ssh/config"},
		{"Signing Activity", "Signing Activity & Audit Log"},
		{"Health & Settings", "Platform Diagnostics"},
	} {
		if err := tester.Click(nav.label); err != nil {
			t.Fatalf("Click %s: %v", nav.label, err)
		}
		if !tester.HasText(nav.expectText) {
			t.Fatalf("after clicking %s expected text %q", nav.label, nav.expectText)
		}
	}

	// 4. Test live identity verification modal approval flow.
	verifyDone := make(chan error, 1)
	go func() {
		res, err := modal.Verify(ctx, auth.SignContext{
			Key: *meta,
			Caller: peer.CallerInfo{
				PID:        4242,
				Executable: "/usr/bin/ssh",
				Cmdline:    "ssh prod-bastion",
			},
			Purpose:     "SSH Authentication",
			SSHUser:     "deploy",
			IsForwarded: true,
		})
		if err != nil {
			verifyDone <- err
			return
		}
		if !res.Approved {
			verifyDone <- auth.ErrDenied
			return
		}
		verifyDone <- nil
	}()

	// Wait briefly until modal becomes pending, then render frame & click Authorize Sign.
	deadline := time.Now().Add(2 * time.Second)
	for modal.Current() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	tester.Frame()
	if !tester.HasText("Authorize Sign") {
		t.Fatalf("expected verification modal with 'Authorize Sign', texts=%v", tester.Texts())
	}
	if err := tester.Click("Authorize Sign"); err != nil {
		t.Fatalf("Click Authorize Sign: %v", err)
	}
	select {
	case err := <-verifyDone:
		if err != nil {
			t.Fatalf("modal Verify returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for modal Verify completion")
	}

	// 5. Tray icon generator produces valid non-empty PNG.
	pngBytes := TrayIconPNG()
	if len(pngBytes) < 32 || string(pngBytes[:4]) != "\x89PNG" {
		t.Fatalf("TrayIconPNG returned invalid PNG (%d bytes)", len(pngBytes))
	}
}
