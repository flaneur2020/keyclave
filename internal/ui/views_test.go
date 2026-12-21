package ui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	mygoui "github.com/egoist/mygo/ui"
	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/app"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/paths"
	"github.com/flaneur2020/keyclave/internal/peer"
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

func TestAppUIRedesignedWorkspaceAndSafety(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := paths.NewFromBase(t.TempDir())
	shotDir := os.Getenv("KEYCLAVE_DUMP_SCREENSHOTS")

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

	// Create a local ~/.ssh/id_legacy key with intentionally insecure 0644 permissions.
	_, rawPriv, _ := ed25519.GenerateKey(rand.Reader)
	pemBytes, err := keystore.MarshalPrivateKeyPEM(rawPriv, "ops@legacy")
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	rawPub, _ := ssh.NewPublicKey(rawPriv.Public())
	localKeyPath := filepath.Join(p.SSHDir, "id_legacy")
	if err := os.WriteFile(localKeyPath, pemBytes, 0o644); err != nil {
		t.Fatalf("write id_legacy: %v", err)
	}
	_ = os.Chmod(localKeyPath, 0o644)
	_ = os.WriteFile(localKeyPath+".pub", ssh.MarshalAuthorizedKey(rawPub), 0o644)

	meta1, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "work-github",
		Comment:   "dev@acme.io",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoEd25519,
		Policy:    config.ApprovalPolicy{Mode: config.ApprovalAlways},
	})
	if err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}
	meta2, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "prod-bastion",
		Comment:   "deploy@prod",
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
		HostName:     "10.20.0.5",
		User:         "deploy",
		KeyID:        meta2.ID,
		ForwardAgent: true,
		Enabled:      true,
	})

	appUI := NewAppUI(svc, modal)
	appUI.SetDarkMode(true)
	tester := mygoui.NewTester(appUI.View, 1080, 680)
	tester.SetDark(true)
	tester.Frame()

	// 1. Dark & Light Keys workspace frames.
	if !tester.HasText("work-github") || !tester.HasText("prod-bastion") || !tester.HasText("id_legacy") {
		t.Fatalf("expected Keys split to display vault & local keys, texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "01-keys-dark.png", tester)

	appUI.SetDarkMode(false)
	tester.SetDark(false)
	tester.Frame()
	dumpFrame(t, shotDir, "02-keys-light.png", tester)

	appUI.SetDarkMode(true)
	tester.SetDark(true)
	tester.Frame()

	// 2. Copy Public Key updates clipboard, and "Nothing" verify policy can be selected.
	if err := tester.Click("Copy Public Key"); err != nil {
		t.Fatalf("Click Copy Public Key: %v", err)
	}
	if got := tester.Clipboard(); got != meta1.PublicKey && got != meta2.PublicKey {
		t.Fatalf("clipboard = %q, expected one of managed public keys", got)
	}
	if err := tester.Click("Nothing"); err != nil {
		t.Fatalf("Click Nothing verify policy: %v", err)
	}
	if !tester.HasText("Signs local requests silently without verification or notification. Forwarded agents still prompt interactively.") {
		t.Fatalf("expected Nothing policy explanation after selecting Nothing, texts=%v", tester.Texts())
	}
	foundNothing := false
	for _, k := range svc.Keys() {
		if k.Policy.Mode == config.ApprovalNothing {
			foundNothing = true
			break
		}
	}
	if !foundNothing {
		t.Fatalf("expected selected key policy to be persisted as %q", config.ApprovalNothing)
	}

	// 3. Select local insecure key -> verify warning -> click Fix (chmod 600).
	if err := tester.Click("id_legacy"); err != nil {
		t.Fatalf("Click id_legacy: %v", err)
	}
	if !tester.HasText("Fix (chmod 600)") {
		t.Fatalf("expected Fix (chmod 600) button for insecure 0644 key, texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "03-local-perm-warn-dark.png", tester)

	if err := tester.Click("Fix (chmod 600)"); err != nil {
		t.Fatalf("Click Fix (chmod 600): %v", err)
	}
	info, err := os.Stat(localKeyPath)
	if err != nil {
		t.Fatalf("Stat localKeyPath: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected permissions 0600 after fix, got %04o", info.Mode().Perm())
	}

	// 4. SSH Config tab (structured table + raw mode).
	if err := tester.Click("SSH Config"); err != nil {
		t.Fatalf("Click SSH Config: %v", err)
	}
	if !tester.HasText("github.com") || !tester.HasText("*.prod.internal") {
		t.Fatalf("expected SSH Config structured table hosts, texts=%v", tester.Texts())
	}
	dumpFrame(t, shotDir, "04-ssh-config-dark.png", tester)

	// 5. Preferences tab (auto-saves without a Save Preferences button).
	if err := tester.Click("Preferences"); err != nil {
		t.Fatalf("Click Preferences: %v", err)
	}
	if !tester.HasText("Launch at login") {
		t.Fatalf("expected Preferences tab Launch at login option, texts=%v", tester.Texts())
	}
	if tester.HasText("Save Preferences") {
		t.Fatalf("expected Save Preferences button to be removed")
	}
	if !tester.HasText("Platform diagnostics") {
		t.Fatalf("expected Preferences tab diagnostics, texts=%v", tester.Texts())
	}
	if sw, ok := tester.AccessByRole(mygoui.RoleSwitch, "Launch at login"); !ok {
		t.Fatalf("expected Launch at login switch in accessibility tree")
	} else {
		if !svc.Config().OpenAtLogin {
			t.Fatalf("expected Launch at login enabled by default")
		}
		if _, err := os.Stat(p.AutostartFile); err != nil {
			t.Fatalf("expected autostart file present by default: %v", err)
		}
		// Toggle off and verify auto-save disables it.
		tester.ClickAt(sw.Bounds.X+sw.Bounds.W/2, sw.Bounds.Y+sw.Bounds.H/2)
		if svc.Config().OpenAtLogin {
			t.Fatalf("expected Launch at login switch toggle to auto-save OpenAtLogin=false")
		}
		if _, err := os.Stat(p.AutostartFile); !os.IsNotExist(err) {
			t.Fatalf("expected autostart file removed on toggle off, err=%v", err)
		}
		// Toggle back on and verify auto-save re-enables it.
		tester.ClickAt(sw.Bounds.X+sw.Bounds.W/2, sw.Bounds.Y+sw.Bounds.H/2)
		if !svc.Config().OpenAtLogin {
			t.Fatalf("expected Launch at login switch toggle to auto-save OpenAtLogin=true")
		}
		if _, err := os.Stat(p.AutostartFile); err != nil {
			t.Fatalf("expected autostart file recreated on toggle on: %v", err)
		}
	}
	if in, ok := tester.AccessByRole(mygoui.RoleTextField, "Verification timeout (seconds)"); !ok {
		t.Fatalf("expected Verification timeout text field in accessibility tree")
	} else {
		tester.ClickAt(in.Bounds.X+in.Bounds.W/2, in.Bounds.Y+in.Bounds.H/2)
		tester.Key(mygoui.Cmd, mygoui.KeyA)
		tester.Type("45")
		if got := svc.Config().PromptTimeoutSeconds; got != 45 {
			t.Fatalf("expected Verification timeout to auto-save 45, got %d", got)
		}
	}
	dumpFrame(t, shotDir, "05-preferences-dark.png", tester)

	// 6. Live Verification modal approval flow.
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
	dumpFrame(t, shotDir, "06-verify-modal-dark.png", tester)

	if err := tester.Click("Authorize Sign"); err != nil {
		t.Fatalf("Click Authorize Sign: %v", err)
	}
	select {
	case err := <-verifyDone:
		if err != nil {
			t.Fatalf("modal Verify error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for modal Verify")
	}

	// 7. Activity tab.
	if err := tester.Click("Activity"); err != nil {
		t.Fatalf("Click Activity: %v", err)
	}
	if !tester.HasText("Lock Cache") {
		t.Fatalf("expected Activity tab toolbar")
	}

	// 8. Tray icon PNG check.
	pngBytes := TrayIconPNG()
	if len(pngBytes) < 32 || string(pngBytes[:4]) != "\x89PNG" {
		t.Fatalf("TrayIconPNG invalid PNG")
	}
}
