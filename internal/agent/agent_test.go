package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/keystore"
	"github.com/flaneur2020/keyclave/internal/policy"
)

func buildUserAuthPayload(user, service string, pub ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		MsgType   byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{
		SessionID: []byte("session-1234"),
		MsgType:   50,
		User:      user,
		Service:   service,
		Method:    "publickey",
		HasSig:    true,
		Algo:      pub.Type(),
		PubKey:    pub.Marshal(),
	})
}

func buildSSHSIGPayload(namespace string) []byte {
	body := ssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  "",
		HashAlgo:  "sha512",
		Hash:      make([]byte, 64),
	})
	return append([]byte("SSHSIG"), body...)
}

func TestInspectSignPayloadAndSessionBind(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(priv.Public())

	ua := InspectSignPayload(buildUserAuthPayload("deploy", "ssh-connection", pub))
	if ua.Purpose != "SSH Authentication" || ua.SSHUser != "deploy" {
		t.Fatalf("unexpected userauth payload info: %+v", ua)
	}

	gitSig := InspectSignPayload(buildSSHSIGPayload("git"))
	if gitSig.Purpose != "Git Commit/Tag Signing" || gitSig.SSHSIGNamespace != "git" {
		t.Fatalf("unexpected git SSHSIG payload info: %+v", gitSig)
	}

	sbBlob := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      pub.Marshal(),
		SessionID:    []byte("sess"),
		Signature:    []byte("sig"),
		IsForwarding: true,
	})
	sb, err := ParseSessionBind(sbBlob)
	if err != nil {
		t.Fatalf("ParseSessionBind: %v", err)
	}
	if !sb.IsForwarded || sb.HostKeyFingerprint != ssh.FingerprintSHA256(pub) {
		t.Fatalf("unexpected session-bind info: %+v", sb)
	}
}

func TestAgentServerEndToEndSignAndForwarding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	reg, err := keystore.NewRegistry(filepath.Join(tmp, "index.json"), keystore.NewMemoryBackend())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	meta, err := reg.Generate(ctx, keystore.GenerateOptions{
		Name:      "prod-ed25519",
		Backend:   config.BackendMemory,
		Algorithm: keystore.AlgoEd25519,
		Policy:    config.ApprovalPolicy{Mode: config.ApprovalTTL, TTLSeconds: 300},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	var mu sync.Mutex
	var seenContexts []auth.SignContext
	verifier := auth.NewChainVerifier(5*time.Second, auth.NewCallbackVerifier("test-popup", true, nil, func(_ context.Context, sc auth.SignContext) (*auth.Result, error) {
		mu.Lock()
		seenContexts = append(seenContexts, sc)
		mu.Unlock()
		return &auth.Result{Approved: true, Verifier: "test-popup"}, nil
	}))
	pol := policy.NewEngine(verifier)
	aud, err := audit.NewLogger(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	sock := filepath.Join(tmp, "agent.sock")
	srv := NewServer(sock, reg, pol, aud)
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("Dial agent socket: %v", err)
	}
	defer conn.Close()

	client := sshagent.NewClient(conn)

	// 1. List must return our managed key without triggering a popup.
	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List: keys=%v err=%v", keys, err)
	}
	pub, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if ssh.FingerprintSHA256(pub) != meta.Fingerprint {
		t.Fatalf("fingerprint mismatch")
	}

	// 2. First sign (SSH userauth) triggers popup and extracts caller PID + SSH user.
	uaPayload := buildUserAuthPayload("deploy", "ssh-connection", pub)
	sig, err := client.Sign(pub, uaPayload)
	if err != nil {
		t.Fatalf("Sign userauth: %v", err)
	}
	if err := pub.Verify(uaPayload, sig); err != nil {
		t.Fatalf("Verify userauth signature: %v", err)
	}

	// 3. Second sign (Git SSHSIG) hits TTL cache (no new popup).
	gitPayload := buildSSHSIGPayload("git")
	gitSig, err := client.Sign(pub, gitPayload)
	if err != nil {
		t.Fatalf("Sign git SSHSIG: %v", err)
	}
	if err := pub.Verify(gitPayload, gitSig); err != nil {
		t.Fatalf("Verify git signature: %v", err)
	}

	// 4. Send session-bind@openssh.com with is_forwarding=true -> next sign MUST prompt!
	sbBlob := ssh.Marshal(struct {
		HostKey      []byte
		SessionID    []byte
		Signature    []byte
		IsForwarding bool
	}{
		HostKey:      pub.Marshal(),
		SessionID:    []byte("remote-session"),
		Signature:    []byte("host-sig"),
		IsForwarding: true,
	})
	if _, err := client.Extension(extSessionBind, sbBlob); err != nil {
		t.Fatalf("session-bind extension failed: %v", err)
	}
	if _, err := client.Sign(pub, uaPayload); err != nil {
		t.Fatalf("Sign after session-bind: %v", err)
	}

	// 5. External ssh-add must be rejected by default.
	_, ephPriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(sshagent.AddedKey{PrivateKey: ephPriv}); err == nil {
		t.Fatalf("expected ssh-add to be rejected by default")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenContexts) != 2 {
		t.Fatalf("expected exactly 2 interactive prompts (initial + forwarded), got %d", len(seenContexts))
	}
	if seenContexts[0].SSHUser != "deploy" || seenContexts[0].Caller.PID <= 0 {
		t.Fatalf("first prompt missing caller/user context: %+v", seenContexts[0])
	}
	if !seenContexts[1].IsForwarded {
		t.Fatalf("second prompt should be marked IsForwarded=true")
	}

	entries := aud.Recent(10)
	if len(entries) != 3 {
		t.Fatalf("expected 3 audit entries, got %d", len(entries))
	}
	if !entries[0].IsForwarded || entries[1].Decision != audit.DecisionCached || entries[2].Decision != audit.DecisionApproved {
		t.Fatalf("unexpected audit entries: %+v", entries)
	}
}
