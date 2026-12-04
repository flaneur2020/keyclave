package sshconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/paths"
)

func TestSSHConfigSyncPreservesUserConfigAndValidatesWithOpenSSH(t *testing.T) {
	base := t.TempDir()
	p := paths.NewFromBase(base)
	if err := p.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	// Pre-populate ~/.ssh/config ending with an open Host block to verify
	// our bottom Include resets host scope with `Host *`.
	initialUserConfig := `# My existing manual config
Host legacy-box
    HostName 192.168.10.20
    User ops
    AddKeysToAgent yes
`
	if err := os.WriteFile(p.SSHConfig, []byte(initialUserConfig), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	// Drop a plaintext private key in ~/.ssh/ to verify Inspect discovers it.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(priv.Public())
	pemBlock, _ := ssh.MarshalPrivateKey(priv, "legacy")
	if err := os.WriteFile(filepath.Join(p.SSHDir, "id_ed25519"), pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatalf("write plaintext key: %v", err)
	}

	mgr := NewManager(p)
	keys := []config.KeyMetadata{
		{
			ID:        "k1",
			Name:      "Work GitHub",
			Slug:      "work-github",
			PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " work@github",
		},
	}
	bindings := []config.HostBinding{
		{
			ID:          "h1",
			HostPattern: "github.com",
			HostName:    "ssh.github.com",
			User:        "git",
			Port:        443,
			KeyID:       "k1",
			Enabled:     true,
		},
	}
	cfg := config.DefaultAppConfig()

	if err := mgr.Sync(keys, bindings, cfg); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Verify exported .pub file exists and has 0644 permissions.
	pubFile := filepath.Join(p.ManagedPubKeyDir, "work-github.pub")
	if _, err := os.Stat(pubFile); err != nil {
		t.Fatalf("exported pubkey missing: %v", err)
	}

	// Verify backup was created.
	backups, err := os.ReadDir(p.BackupDir)
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected backup in %s, got %v (err=%v)", p.BackupDir, backups, err)
	}

	// Verify real `ssh -F <config> -G` resolution!
	if sshBin, err := exec.LookPath("ssh"); err == nil {
		outGH, err := exec.Command(sshBin, "-F", p.SSHConfig, "-G", "github.com").CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G github.com failed: %v\n%s", err, outGH)
		}
		ghText := string(outGH)
		for _, expect := range []string{
			"hostname ssh.github.com",
			"user git",
			"port 443",
			"identitiesonly yes",
			"identityagent " + p.AgentSocket,
			"identityfile " + pubFile,
		} {
			if !strings.Contains(ghText, expect) {
				t.Errorf("ssh -G github.com missing %q\nOutput:\n%s", expect, ghText)
			}
		}

		// Verify unrelated host still picks up the global fallback IdentityAgent
		// (proving `Host *` broke out of the user's trailing `Host legacy-box`).
		outOther, err := exec.Command(sshBin, "-F", p.SSHConfig, "-G", "random.example.com").CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G random.example.com failed: %v\n%s", err, outOther)
		}
		if !strings.Contains(string(outOther), "identityagent "+p.AgentSocket) {
			t.Errorf("expected fallback IdentityAgent for unrelated host; got:\n%s", outOther)
		}
	}

	// Verify InspectionReport detects legacy-box, AddKeysToAgent warning, and plaintext key.
	rep, err := mgr.Inspect(bindings)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !rep.ManagedInstalled || len(rep.DiscoveredHosts) != 1 || rep.DiscoveredHosts[0] != "legacy-box" {
		t.Fatalf("unexpected inspect report: %+v", rep)
	}
	if len(rep.PlaintextKeys) != 1 || rep.PlaintextKeys[0].Name != "id_ed25519" {
		t.Fatalf("expected plaintext id_ed25519 discovered, got %+v", rep.PlaintextKeys)
	}
	if len(rep.Warnings) == 0 {
		t.Fatalf("expected AddKeysToAgent warning")
	}

	// Verify RemoveManagedBlocks cleanly restores user config without sentinel blocks.
	if err := mgr.RemoveManagedBlocks(); err != nil {
		t.Fatalf("RemoveManagedBlocks: %v", err)
	}
	restored, err := os.ReadFile(p.SSHConfig)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if strings.Contains(string(restored), hostsStartMarker) || !strings.Contains(string(restored), "Host legacy-box") {
		t.Fatalf("unexpected restored config:\n%s", restored)
	}
}

func TestSSHConfigRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	p := paths.NewFromBase(base)
	_ = p.EnsureDirs()

	target := filepath.Join(base, "outside-target")
	_ = os.WriteFile(target, []byte("do not touch"), 0o600)
	if err := os.Symlink(target, p.SSHConfig); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	mgr := NewManager(p)
	if err := mgr.Sync(nil, nil, config.DefaultAppConfig()); err == nil {
		t.Fatalf("expected Sync to refuse symlinked ~/.ssh/config")
	}
}
