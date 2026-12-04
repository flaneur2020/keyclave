package keystore

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/flaneur2020/keyclave/internal/config"
)

func TestRegistryGenerateSignReloadAndDelete(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	idx := filepath.Join(tmp, "index.json")

	mem := NewMemoryBackend()
	reg, err := NewRegistry(idx, mem)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	algos := []struct {
		name  string
		algo  string
		flags uint32
		want  string
	}{
		{"ed-key", AlgoEd25519, 0, ssh.KeyAlgoED25519},
		{"ec-key", AlgoECDSAP256, 0, ssh.KeyAlgoECDSA256},
		{"rsa-256", AlgoRSA2048, uint32(agent.SignatureFlagRsaSha256), ssh.KeyAlgoRSASHA256},
		{"rsa-512", AlgoRSA2048, uint32(agent.SignatureFlagRsaSha512), ssh.KeyAlgoRSASHA512},
	}

	payload := []byte("keyclave-test-signing-payload")
	for _, tc := range algos {
		meta, err := reg.Generate(ctx, GenerateOptions{
			Name:      tc.name,
			Backend:   config.BackendMemory,
			Algorithm: tc.algo,
		})
		if err != nil {
			t.Fatalf("Generate(%s): %v", tc.name, err)
		}

		pub, err := ParseAuthorizedPublicKey(meta.PublicKey)
		if err != nil {
			t.Fatalf("ParseAuthorizedPublicKey: %v", err)
		}

		found, ok := reg.FindByPublicKey(pub)
		if !ok || found.ID != meta.ID {
			t.Fatalf("FindByPublicKey failed for %s", tc.name)
		}

		sig, err := reg.Sign(ctx, meta.ID, payload, SignOptions{Flags: tc.flags})
		if err != nil {
			t.Fatalf("Sign(%s): %v", tc.name, err)
		}
		if sig.Format != tc.want {
			t.Fatalf("Sign(%s) format = %q, want %q", tc.name, sig.Format, tc.want)
		}
		if err := pub.Verify(payload, sig); err != nil {
			t.Fatalf("Verify(%s) failed: %v", tc.name, err)
		}
	}

	// Verify metadata persistence across reload.
	reg2, err := NewRegistry(idx, mem)
	if err != nil {
		t.Fatalf("reload NewRegistry: %v", err)
	}
	if got := len(reg2.List()); got != len(algos) {
		t.Fatalf("reloaded key count = %d, want %d", got, len(algos))
	}

	// Verify unique slug deduplication.
	dup, err := reg2.Generate(ctx, GenerateOptions{
		Name:      "ed-key",
		Backend:   config.BackendMemory,
		Algorithm: AlgoEd25519,
	})
	if err != nil {
		t.Fatalf("Generate duplicate name: %v", err)
	}
	if dup.Slug != "ed-key-2" {
		t.Fatalf("duplicate slug = %q, want ed-key-2", dup.Slug)
	}

	if err := reg2.Delete(ctx, dup.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := reg2.Get(dup.ID); ok {
		t.Fatalf("deleted key still present in registry")
	}
}

func TestRegistryImportUnencryptedAndEncrypted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	reg, err := NewRegistry(filepath.Join(tmp, "index.json"), NewMemoryBackend())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	plainPEM, err := MarshalPrivateKeyPEM(priv, "plain@test")
	if err != nil {
		t.Fatalf("MarshalPrivateKeyPEM: %v", err)
	}
	m1, err := reg.Import(ctx, plainPEM, ImportOptions{
		Name:    "imported-plain",
		Backend: config.BackendMemory,
	})
	if err != nil {
		t.Fatalf("Import plain: %v", err)
	}

	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "enc@test", []byte("s3cr3t-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	encPEM := pem.EncodeToMemory(encBlock)

	// Missing passphrase must fail.
	if _, err := reg.Import(ctx, encPEM, ImportOptions{
		Name:    "should-fail",
		Backend: config.BackendMemory,
	}); err == nil {
		t.Fatalf("expected error importing encrypted key without passphrase")
	}

	m2, err := reg.Import(ctx, encPEM, ImportOptions{
		Name:       "imported-enc",
		Backend:    config.BackendMemory,
		Passphrase: []byte("s3cr3t-pass"),
	})
	if err != nil {
		t.Fatalf("Import encrypted: %v", err)
	}
	if m1.Fingerprint != m2.Fingerprint {
		t.Fatalf("fingerprints differ: %s vs %s", m1.Fingerprint, m2.Fingerprint)
	}
}

func TestECDSADERToSSHSignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	data := []byte("secure-enclave-payload")
	digest := sha256.Sum256(data)
	derSig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	sshSig, err := ECDSADERToSSHSignature(AlgoECDSAP256, derSig)
	if err != nil {
		t.Fatalf("ECDSADERToSSHSignature: %v", err)
	}
	if err := sshPub.Verify(data, sshSig); err != nil {
		t.Fatalf("Verify converted ECDSA signature failed: %v", err)
	}
}
