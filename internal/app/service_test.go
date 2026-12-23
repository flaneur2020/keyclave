package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/ipc"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/paths"
)

func TestServiceLifecycleIPCImportAndDoctor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := paths.NewFromBase(t.TempDir())
	verifier := auth.NewChainVerifier(5*time.Second, auth.NewCallbackVerifier("auto-ok", true, nil, func(_ context.Context, _ auth.SignContext) (*auth.Result, error) {
		return &auth.Result{Approved: true, Verifier: "auto-ok"}, nil
	}))

	svc, err := NewService(Options{
		Paths:    p,
		Backends: []keystore.KeyBackend{keystore.NewMemoryBackend()},
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer svc.Stop()

	// Generate key & bind host.
	key, err := svc.GenerateKey(ctx, keystore.GenerateOptions{
		Name:      "work-key",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoEd25519,
		Policy:    config.ApprovalPolicy{Mode: config.ApprovalTTL, TTLSeconds: 300},
	})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := svc.UpsertHost(config.HostBinding{
		HostPattern: "git.company.internal",
		User:        "git",
		KeyID:       key.ID,
		Enabled:     true,
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// Self-test sign caches 1 TTL approval.
	if err := svc.TestSign(ctx, key.ID); err != nil {
		t.Fatalf("TestSign: %v", err)
	}

	// Verify control.sock RPC status & lock.
	var st StatusSnapshot
	if err := ipc.Call(p.ControlSocket, "status", nil, &st); err != nil {
		t.Fatalf("IPC status: %v", err)
	}
	if !st.AgentRunning || st.KeyCount != 1 || st.HostCount != 1 || st.CachedApprovals != 1 {
		t.Fatalf("unexpected IPC status snapshot: %+v", st)
	}

	var locked map[string]bool
	if err := ipc.Call(p.ControlSocket, "lock", nil, &locked); err != nil {
		t.Fatalf("IPC lock: %v", err)
	}
	if svc.Status().CachedApprovals != 0 {
		t.Fatalf("expected 0 cached approvals after IPC lock")
	}

	// Import existing plaintext key with deleteSource=true.
	_, rawPriv, _ := ed25519.GenerateKey(rand.Reader)
	pemBytes, err := keystore.MarshalPrivateKeyPEM(rawPriv, "legacy")
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	srcFile := filepath.Join(p.SSHDir, "legacy_id")
	if err := os.WriteFile(srcFile, pemBytes, 0o600); err != nil {
		t.Fatalf("write legacy_id: %v", err)
	}
	imported, err := svc.ImportKeyFromFile(ctx, srcFile, keystore.ImportOptions{
		Name:    "migrated-legacy",
		Backend: config.BackendMemory,
	}, true)
	if err != nil {
		t.Fatalf("ImportKeyFromFile: %v", err)
	}
	if _, err := os.Stat(srcFile); !os.IsNotExist(err) {
		t.Fatalf("expected source plaintext key %s to be deleted", srcFile)
	}
	if imported.Name != "migrated-legacy" {
		t.Fatalf("unexpected imported key: %+v", imported)
	}

	// Verify Doctor report.
	doc, err := svc.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if !doc.AgentRunning || len(doc.Backends) == 0 || len(doc.Verifiers) == 0 {
		t.Fatalf("unexpected doctor report: %+v", doc)
	}

	// Verify Launch at login defaults to true and creates the autostart entry on first start.
	cfg := svc.Config()
	if !cfg.OpenAtLogin {
		t.Fatalf("expected OpenAtLogin true by default")
	}
	if _, err := os.Stat(p.AutostartFile); err != nil {
		t.Fatalf("expected autostart file at %s by default: %v", p.AutostartFile, err)
	}
	if !svc.RefreshAutostartState() {
		t.Fatalf("expected RefreshAutostartState true by default")
	}

	cfg.OpenAtLogin = false
	if err := svc.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig disable OpenAtLogin: %v", err)
	}
	if _, err := os.Stat(p.AutostartFile); !os.IsNotExist(err) {
		t.Fatalf("expected autostart file removed after disabling, err=%v", err)
	}
	if svc.RefreshAutostartState() {
		t.Fatalf("expected RefreshAutostartState false after disabling")
	}

	cfg.OpenAtLogin = true
	if err := svc.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig re-enable OpenAtLogin: %v", err)
	}
	if _, err := os.Stat(p.AutostartFile); err != nil {
		t.Fatalf("expected autostart file recreated after enabling: %v", err)
	}
	if !svc.RefreshAutostartState() {
		t.Fatalf("expected RefreshAutostartState true after re-enabling")
	}

	// Simulate an upgrade where an existing autostart entry still points at an old binary.
	staleEntry := "[Desktop Entry]\nType=Application\nName=Keyclave\nExec=\"/nonexistent/keyclave_0.5.0.AppImage\" --autostart\nX-GNOME-Autostart-enabled=true\n"
	if err := os.WriteFile(p.AutostartFile, []byte(staleEntry), 0o644); err != nil {
		t.Fatalf("write stale autostart entry: %v", err)
	}
	_ = svc.Stop()
	svc2, err := NewService(Options{
		Paths:    p,
		Backends: []keystore.KeyBackend{keystore.NewMemoryBackend()},
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("NewService reload: %v", err)
	}
	if err := svc2.Start(ctx); err != nil {
		t.Fatalf("Start reload: %v", err)
	}
	defer svc2.Stop()
	refreshed, err := os.ReadFile(p.AutostartFile)
	if err != nil {
		t.Fatalf("ReadFile refreshed autostart: %v", err)
	}
	if string(refreshed) == staleEntry {
		t.Fatalf("expected Service.Start to refresh stale autostart executable path")
	}
}
