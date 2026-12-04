package keystore

import (
	"context"
	"crypto"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
)

// MemoryBackend is an ephemeral in-memory keystore intended exclusively for automated tests.
type MemoryBackend struct {
	mu   sync.RWMutex
	keys map[string]crypto.Signer
}

// NewMemoryBackend creates a new in-memory backend for testing.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{keys: make(map[string]crypto.Signer)}
}

func (m *MemoryBackend) Type() config.BackendType { return config.BackendMemory }

func (m *MemoryBackend) Available(_ context.Context) (bool, string) {
	return true, "In-memory test keystore"
}

func (m *MemoryBackend) SupportedAlgorithms() []string {
	return []string{AlgoEd25519, AlgoECDSAP256, AlgoRSA2048}
}

func (m *MemoryBackend) SupportsImport() bool { return true }

func (m *MemoryBackend) Generate(_ context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	signer, err := GenerateSoftwareKey(opts.Algorithm)
	if err != nil {
		return nil, false, err
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	m.keys[keyID] = signer
	m.mu.Unlock()
	return pub, false, nil
}

func (m *MemoryBackend) Import(_ context.Context, keyID string, rawPrivateKey any, _ ImportOptions) (ssh.PublicKey, bool, error) {
	signer, ok := rawPrivateKey.(crypto.Signer)
	if !ok {
		return nil, false, fmt.Errorf("unsupported private key type %T", rawPrivateKey)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	m.keys[keyID] = signer
	m.mu.Unlock()
	return pub, false, nil
}

func (m *MemoryBackend) Delete(_ context.Context, keyID string) error {
	m.mu.Lock()
	delete(m.keys, keyID)
	m.mu.Unlock()
	return nil
}

func (m *MemoryBackend) Sign(_ context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	m.mu.RLock()
	signer, ok := m.keys[keyID]
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("memory key %s not found", keyID)
	}
	return SignWithCryptoSigner(signer, data, opts.Flags)
}
