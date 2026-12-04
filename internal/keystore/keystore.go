package keystore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/memsec"
)

// Common SSH key algorithm identifiers.
const (
	AlgoECDSAP256 = "ecdsa-sha2-nistp256"
	AlgoECDSAP384 = "ecdsa-sha2-nistp384"
	AlgoEd25519   = "ssh-ed25519"
	AlgoRSA2048   = "rsa-2048"
	AlgoRSA4096   = "rsa-4096"
)

// GenerateOptions configures creation of a new managed SSH key.
type GenerateOptions struct {
	Name      string
	Comment   string
	Backend   config.BackendType
	Algorithm string
	PIN       []byte // Optional TPM userAuth PIN
	Policy    config.ApprovalPolicy
}

// ImportOptions configures importing an existing SSH private key.
type ImportOptions struct {
	Name       string
	Comment    string
	Backend    config.BackendType
	Passphrase []byte // Passphrase if the imported PEM is encrypted
	PIN        []byte // Optional TPM userAuth PIN when importing to tpm2-sealed
	Policy     config.ApprovalPolicy
}

// SignOptions carries per-request signing parameters from the agent/auth layer.
type SignOptions struct {
	Flags   uint32
	PIN     []byte // Optional TPM userAuth PIN collected from user
	AuthCtx any    // Optional OS auth handle (e.g., macOS LAContext ID)
}

// KeyBackend abstracts a platform-specific cryptographic storage mechanism.
type KeyBackend interface {
	Type() config.BackendType
	Available(ctx context.Context) (bool, string)
	SupportedAlgorithms() []string
	SupportsImport() bool
	Generate(ctx context.Context, keyID string, opts GenerateOptions) (pub ssh.PublicKey, hasPIN bool, err error)
	Import(ctx context.Context, keyID string, rawPrivateKey any, opts ImportOptions) (pub ssh.PublicKey, hasPIN bool, err error)
	Delete(ctx context.Context, keyID string) error
	Sign(ctx context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error)
}

// BackendStatus reports runtime availability of a backend for diagnostics and UI.
type BackendStatus struct {
	Type                config.BackendType `json:"type"`
	DisplayName         string             `json:"display_name"`
	Hardware            bool               `json:"hardware"`
	Available           bool               `json:"available"`
	Detail              string             `json:"detail"`
	SupportedAlgorithms []string           `json:"supported_algorithms"`
	SupportsImport      bool               `json:"supports_import"`
}

// Registry manages metadata persistence and dispatches cryptographic operations to backends.
type Registry struct {
	mu        sync.RWMutex
	indexPath string
	backends  map[config.BackendType]KeyBackend
	order     []config.BackendType
	keys      map[string]*config.KeyMetadata
	pubIndex  map[string]string // AuthorizedKey fingerprint -> keyID
}

// NewRegistry creates a Registry backed by indexPath and loads any existing key metadata.
func NewRegistry(indexPath string, backends ...KeyBackend) (*Registry, error) {
	r := &Registry{
		indexPath: indexPath,
		backends:  make(map[config.BackendType]KeyBackend),
		keys:      make(map[string]*config.KeyMetadata),
		pubIndex:  make(map[string]string),
	}
	for _, b := range backends {
		r.RegisterBackend(b)
	}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

// RegisterBackend adds or replaces a backend in priority order.
func (r *Registry) RegisterBackend(b KeyBackend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.backends[b.Type()]; !exists {
		r.order = append(r.order, b.Type())
	}
	r.backends[b.Type()] = b
}

// BackendStatuses checks availability of all registered backends.
func (r *Registry) BackendStatuses(ctx context.Context) []BackendStatus {
	r.mu.RLock()
	order := slices.Clone(r.order)
	backends := make([]KeyBackend, 0, len(order))
	for _, t := range order {
		backends = append(backends, r.backends[t])
	}
	r.mu.RUnlock()

	out := make([]BackendStatus, 0, len(backends))
	for _, b := range backends {
		ok, detail := b.Available(ctx)
		out = append(out, BackendStatus{
			Type:                b.Type(),
			DisplayName:         b.Type().DisplayName(),
			Hardware:            b.Type().IsHardware(),
			Available:           ok,
			Detail:              detail,
			SupportedAlgorithms: b.SupportedAlgorithms(),
			SupportsImport:      b.SupportsImport(),
		})
	}
	return out
}

// PreferredBackend returns the highest-priority available backend (hardware preferred).
func (r *Registry) PreferredBackend(ctx context.Context) (config.BackendType, error) {
	statuses := r.BackendStatuses(ctx)
	for _, st := range statuses {
		if st.Available {
			return st.Type, nil
		}
	}
	return "", errors.New("no available keystore backend found on this system")
}

// List returns all managed key metadata sorted by creation time (newest first).
func (r *Registry) List() []config.KeyMetadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]config.KeyMetadata, 0, len(r.keys))
	for _, k := range r.keys {
		cp := *k
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b config.KeyMetadata) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// Get returns metadata for a key ID.
func (r *Registry) Get(id string) (*config.KeyMetadata, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.keys[id]
	if !ok {
		return nil, false
	}
	cp := *k
	return &cp, true
}

// FindByPublicKey resolves an ssh.PublicKey to its managed KeyMetadata.
func (r *Registry) FindByPublicKey(pub ssh.PublicKey) (*config.KeyMetadata, bool) {
	if pub == nil {
		return nil, false
	}
	fp := ssh.FingerprintSHA256(pub)
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.pubIndex[fp]
	if !ok {
		return nil, false
	}
	k, ok := r.keys[id]
	if !ok {
		return nil, false
	}
	cp := *k
	return &cp, true
}

// Generate creates a new key in the selected (or preferred) backend and persists its metadata.
func (r *Registry) Generate(ctx context.Context, opts GenerateOptions) (*config.KeyMetadata, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("key name is required")
	}
	if opts.Backend == "" {
		b, err := r.PreferredBackend(ctx)
		if err != nil {
			return nil, err
		}
		opts.Backend = b
	}
	backend, err := r.getBackend(opts.Backend)
	if err != nil {
		return nil, err
	}
	if ok, reason := backend.Available(ctx); !ok {
		return nil, fmt.Errorf("backend %s unavailable: %s", opts.Backend, reason)
	}
	if opts.Algorithm == "" {
		algs := backend.SupportedAlgorithms()
		if len(algs) == 0 {
			return nil, fmt.Errorf("backend %s exposes no algorithms", opts.Backend)
		}
		opts.Algorithm = algs[0]
	}
	if opts.Comment == "" {
		opts.Comment = opts.Name + "@keyclave"
	}
	if opts.Policy.Mode == "" {
		opts.Policy = config.ApprovalPolicy{Mode: config.ApprovalAlways, TTLSeconds: 300}
	}

	keyID := uuid.NewString()
	pub, hasPIN, err := backend.Generate(ctx, keyID, opts)
	if err != nil {
		return nil, err
	}

	return r.registerKey(keyID, opts.Name, opts.Comment, opts.Backend, pub, hasPIN, opts.Policy)
}

// Import imports an existing OpenSSH / PEM private key into a compatible backend.
func (r *Registry) Import(ctx context.Context, pemBytes []byte, opts ImportOptions) (*config.KeyMetadata, error) {
	if strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("key name is required")
	}

	var rawKey any
	var err error
	if len(opts.Passphrase) > 0 {
		rawKey, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, opts.Passphrase)
	} else {
		rawKey, err = ssh.ParseRawPrivateKey(pemBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	if opts.Backend == "" {
		// Pick first available backend that supports import.
		for _, st := range r.BackendStatuses(ctx) {
			if st.Available && st.SupportsImport {
				opts.Backend = st.Type
				break
			}
		}
		if opts.Backend == "" {
			return nil, errors.New("no available backend supports key import")
		}
	}

	backend, err := r.getBackend(opts.Backend)
	if err != nil {
		return nil, err
	}
	if !backend.SupportsImport() {
		return nil, fmt.Errorf("backend %s does not support importing external keys", opts.Backend)
	}
	if ok, reason := backend.Available(ctx); !ok {
		return nil, fmt.Errorf("backend %s unavailable: %s", opts.Backend, reason)
	}
	if opts.Comment == "" {
		opts.Comment = opts.Name + "@keyclave"
	}
	if opts.Policy.Mode == "" {
		opts.Policy = config.ApprovalPolicy{Mode: config.ApprovalAlways, TTLSeconds: 300}
	}

	keyID := uuid.NewString()
	pub, hasPIN, err := backend.Import(ctx, keyID, rawKey, opts)
	if err != nil {
		return nil, err
	}

	return r.registerKey(keyID, opts.Name, opts.Comment, opts.Backend, pub, hasPIN, opts.Policy)
}

func (r *Registry) registerKey(
	keyID, name, comment string,
	backend config.BackendType,
	pub ssh.PublicKey,
	hasPIN bool,
	policy config.ApprovalPolicy,
) (*config.KeyMetadata, error) {
	fp := ssh.FingerprintSHA256(pub)
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		authorized = authorized + " " + comment
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	slug := uniqueSlugLocked(name, r.keys)
	meta := &config.KeyMetadata{
		ID:          keyID,
		Name:        strings.TrimSpace(name),
		Slug:        slug,
		Comment:     comment,
		Backend:     backend,
		Algorithm:   pub.Type(),
		Fingerprint: fp,
		PublicKey:   authorized,
		HasPIN:      hasPIN,
		Policy:      policy,
		CreatedAt:   time.Now().UTC(),
	}
	r.keys[keyID] = meta
	r.pubIndex[fp] = keyID

	if err := r.saveLocked(); err != nil {
		delete(r.keys, keyID)
		delete(r.pubIndex, fp)
		return nil, err
	}

	cp := *meta
	return &cp, nil
}

// UpdatePolicy updates a key's approval policy and persists the registry.
func (r *Registry) UpdatePolicy(keyID string, policy config.ApprovalPolicy) (*config.KeyMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("key %s not found", keyID)
	}
	k.Policy = policy
	if err := r.saveLocked(); err != nil {
		return nil, err
	}
	cp := *k
	return &cp, nil
}

// SetLoaded toggles whether a managed key is active/loaded in the SSH agent.
func (r *Registry) SetLoaded(keyID string, loaded bool) (*config.KeyMetadata, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("key %s not found", keyID)
	}
	k.Unloaded = !loaded
	if err := r.saveLocked(); err != nil {
		return nil, err
	}
	cp := *k
	return &cp, nil
}

// MarkUsed records the last-used timestamp for a key.
func (r *Registry) MarkUsed(keyID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[keyID]
	if !ok {
		return
	}
	now := time.Now().UTC()
	k.LastUsedAt = &now
	_ = r.saveLocked()
}

// Delete removes a key from its cryptographic backend and from the registry.
func (r *Registry) Delete(ctx context.Context, keyID string) error {
	r.mu.Lock()
	k, ok := r.keys[keyID]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("key %s not found", keyID)
	}
	backend, exists := r.backends[k.Backend]
	r.mu.Unlock()

	if exists {
		if err := backend.Delete(ctx, keyID); err != nil {
			return fmt.Errorf("delete from backend %s: %w", k.Backend, err)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pubIndex, k.Fingerprint)
	delete(r.keys, keyID)
	return r.saveLocked()
}

// Sign delegates signing to the key's storage backend.
func (r *Registry) Sign(ctx context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	r.mu.RLock()
	k, ok := r.keys[keyID]
	if !ok {
		r.mu.RUnlock()
		return nil, fmt.Errorf("key %s not found", keyID)
	}
	backend, exists := r.backends[k.Backend]
	r.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("backend %s is not registered on this platform", k.Backend)
	}

	sig, err := backend.Sign(ctx, keyID, data, opts)
	if err != nil {
		return nil, err
	}
	r.MarkUsed(keyID)
	return sig, nil
}

func (r *Registry) getBackend(t config.BackendType) (KeyBackend, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.backends[t]
	if !ok {
		return nil, fmt.Errorf("backend %s is not supported on this platform", t)
	}
	return b, nil
}

func (r *Registry) load() error {
	data, err := os.ReadFile(r.indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var list []*config.KeyMetadata
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, k := range list {
		r.keys[k.ID] = k
		r.pubIndex[k.Fingerprint] = k.ID
	}
	return nil
}

func (r *Registry) saveLocked() error {
	list := make([]*config.KeyMetadata, 0, len(r.keys))
	for _, k := range r.keys {
		list = append(list, k)
	}
	slices.SortFunc(list, func(a, b *config.KeyMetadata) int {
		return strings.Compare(a.ID, b.ID)
	})
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return config.AtomicWriteFile(r.indexPath, data, 0o600)
}

var slugRe = regexp.MustCompile(`[^a-z0-9-]+`)

func uniqueSlugLocked(name string, existing map[string]*config.KeyMetadata) string {
	base := strings.ToLower(strings.TrimSpace(name))
	base = strings.ReplaceAll(base, " ", "-")
	base = strings.ReplaceAll(base, "_", "-")
	base = slugRe.ReplaceAllString(base, "")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "key"
	}
	candidate := base
	used := make(map[string]bool, len(existing))
	for _, k := range existing {
		used[k.Slug] = true
	}
	for i := 2; used[candidate]; i++ {
		candidate = fmt.Sprintf("%s-%d", base, i)
	}
	return candidate
}

// GenerateSoftwareKey creates a standard crypto.Signer for software/keyring backends.
func GenerateSoftwareKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "", AlgoEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case AlgoECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgoECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case AlgoRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case AlgoRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}
}

// MarshalPrivateKeyPEM encodes a crypto private key in OpenSSH PEM format.
func MarshalPrivateKeyPEM(priv any, comment string) ([]byte, error) {
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}

// SignWithPEMBytes parses an OpenSSH PEM private key inside a locked buffer, signs data,
// and wipes the private key buffer immediately.
func SignWithPEMBytes(pemBytes []byte, data []byte, flags uint32) (*ssh.Signature, error) {
	locked := memsec.NewLockedBuffer(pemBytes)
	defer locked.Destroy()

	raw, err := ssh.ParseRawPrivateKey(locked.Bytes())
	if err != nil {
		return nil, err
	}
	signer, ok := raw.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("parsed key type %T does not implement crypto.Signer", raw)
	}
	return SignWithCryptoSigner(signer, data, flags)
}

// SignWithCryptoSigner signs data with a crypto.Signer honoring OpenSSH RSA-SHA2 flags.
func SignWithCryptoSigner(cs crypto.Signer, data []byte, flags uint32) (*ssh.Signature, error) {
	sshSigner, err := ssh.NewSignerFromSigner(cs)
	if err != nil {
		return nil, err
	}
	if algSigner, ok := sshSigner.(ssh.AlgorithmSigner); ok {
		alg := sshSigner.PublicKey().Type()
		if alg == ssh.KeyAlgoRSA {
			sigFlags := agent.SignatureFlags(flags)
			switch {
			case sigFlags&agent.SignatureFlagRsaSha512 != 0:
				alg = ssh.KeyAlgoRSASHA512
			case sigFlags&agent.SignatureFlagRsaSha256 != 0:
				alg = ssh.KeyAlgoRSASHA256
			}
		}
		return algSigner.SignWithAlgorithm(rand.Reader, data, alg)
	}
	return sshSigner.Sign(rand.Reader, data)
}

// ECDSADERToSSHSignature converts an ASN.1 DER-encoded ECDSA signature into
// an OpenSSH ssh.Signature for the given algorithm (e.g. ecdsa-sha2-nistp256).
func ECDSADERToSSHSignature(algo string, derSig []byte) (*ssh.Signature, error) {
	var parsed struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(derSig, &parsed); err != nil {
		return nil, fmt.Errorf("unmarshal ECDSA DER signature: %w", err)
	}
	if parsed.R == nil || parsed.S == nil {
		return nil, errors.New("invalid ECDSA signature components")
	}
	blob := ssh.Marshal(struct {
		R *big.Int
		S *big.Int
	}{R: parsed.R, S: parsed.S})
	return &ssh.Signature{
		Format: algo,
		Blob:   blob,
	}, nil
}

// ParseAuthorizedPublicKey parses a stored OpenSSH public key line into ssh.PublicKey.
func ParseAuthorizedPublicKey(line string) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return pub, err
}
