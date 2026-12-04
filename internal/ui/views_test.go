package ui

import (
	"context"
	"image/png"
	"os"
	"path/filepath"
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

func dumpFrame(t *testing.T, dir, name string, tester *mygoui.Tester) {
	t.Helper()
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll screenshots: %v", err)
	}
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("Create screenshot %s: %v", name, err)
	}
	defer f.Close()
	if err := png.Encode(f, tester.Image()); err != nil {
		t.Fatalf("Encode PNG %s: %v", name, err)
	}
}

func TestAppUIHeadlessNavigationClipboardAndModalVerifier(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := paths.NewFromBase(t.TempDir())
	shotDir := os.Getenv("SSHBUDDY_DUMP_SCREENSHOTS")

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
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer svc.Stop()

	meta1, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "work-github",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoEd25519,
		Policy:    config.ApprovalPolicy{Mode: config.ApprovalAlways},
	})
	if err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}
	meta2, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "prod-bastion",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoECDSAP256,
		Policy:    config.ApprovalPolicy{Mode: config.ApprovalTTL, TTLSeconds: 300},
	})
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}
	_, _ = svc.UpsertHost(config.HostBinding{
		HostPattern: "github.com",
		HostName:    "ssh.github.com",
		User:        "git",
		Port:        443,
		KeyID:       meta1.ID,
		Enabled:     true,
	})
	_, _ = svc.UpsertHost(config.HostBinding{
		HostPattern:  "*.prod.internal",
		User:         "deploy",
		KeyID:        meta2.ID,
		ForwardAgent: true,
		Enabled:      true,
	})

	appUI := NewAppUI(svc, modal)
	appUI.SetThemeMode(2) // Dark mode
	tester := mygoui.NewTester(appUI.View, 1120, 740)
	tester.SetDark(true)
	tester.Frame()

	// 1. Keys view displays both keys and inspector details.
	if !tester.HasText("work-github") || !tester.HasText("prod-bastion") {
		t.Fatalf("expected Keys view to render both keys, texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "01-keys-dark.png", tester)

	// Switch to Light mode and capture.
	appUI.SetThemeMode(1)
	tester.SetDark(false)
	tester.Frame()
	dumpFrame(t, shotDir, "02-keys-light.png", tester)

	// Return to Dark mode for remaining interactions.
	appUI.SetThemeMode(2)
	tester.SetDark(true)
	tester.Frame()

	// 2. Clicking Copy PubKey copies the selected key's authorized public key.
	if err := tester.Click("Copy PubKey"); err != nil {
		t.Fatalf("Click Copy PubKey: %v", err)
	}
	if got := tester.Clipboard(); got != meta1.PublicKey && got != meta2.PublicKey {
		t.Fatalf("clipboard = %q, expected one of the managed public keys", got)
	}

	// 3. Navigate across all sidebar sections.
	if err := tester.Click("SSH Hosts & Config"); err != nil {
		t.Fatalf("Click SSH Hosts & Config: %v", err)
	}
	if !tester.HasText("SSH Hosts & ~/.ssh/config") || !tester.HasText("github.com") {
		t.Fatalf("expected Hosts view content, texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "03-hosts-dark.png", tester)

	if err := tester.Click("Health & Settings"); err != nil {
		t.Fatalf("Click Health & Settings: %v", err)
	}
	if !tester.HasText("Platform Diagnostics") {
		t.Fatalf("expected Health & Settings view content")
	}
	dumpFrame(t, shotDir, "04-settings-dark.png", tester)

	// 4. Test live identity verification modal approval flow.
	verifyDone := make(chan error, 1)
	go func() {
		res, err := modal.Verify(ctx, auth.SignContext{
			Key: *meta2,
			Caller: peer.CallerInfo{
				PID:        4242,
				Executable: "/usr/bin/ssh",
				Cmdline:    "ssh deploy@bastion.prod.internal",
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

	deadline := time.Now().Add(2 * time.Second)
	for modal.Current() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	tester.Frame()
	if !tester.HasText("Authorize Sign") {
		t.Fatalf("expected verification modal with 'Authorize Sign', texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "05-verify-modal-dark.png", tester)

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

	// Navigate to Signing Activity
	if err := tester.Click("Signing Activity"); err != nil {
		t.Fatalf("Click Signing Activity: %v", err)
	}
	if !tester.HasText("Signing Activity & Audit Log") {
		t.Fatalf("expected Signing Activity view")
	}

	// 5. Tray icon generator produces valid non-empty PNG.
	pngBytes := TrayIconPNG()
	if len(pngBytes) < 32 || string(pngBytes[:4]) != "\x89PNG" {
		t.Fatalf("TrayIconPNG returned invalid PNG (%d bytes)", len(pngBytes))
	}
}
