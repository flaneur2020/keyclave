//go:build linux

package keystore

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/memsec"
)

const defaultTPMDevice = "/dev/tpmrm0"

// TPMOpener opens a TPM 2.0 transport (defaults to /dev/tpmrm0).
type TPMOpener func() (transport.TPMCloser, error)

func defaultTPMOpener(devicePath string) TPMOpener {
	return func() (transport.TPMCloser, error) {
		return linuxtpm.Open(devicePath)
	}
}

func checkTPMAvailable(devicePath string, open TPMOpener) (bool, string) {
	if open == nil {
		open = defaultTPMOpener(devicePath)
	}
	if devicePath != "" {
		if _, err := os.Stat(devicePath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, fmt.Sprintf("%s not found (no TPM 2.0 hardware or kernel tpm_tis/tpm_crb module not loaded)", devicePath)
			}
			return false, fmt.Sprintf("cannot access %s: %v", devicePath, err)
		}
	}
	tpm, err := open()
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return false, fmt.Sprintf("permission denied opening %s (add your user to the 'tss' group or install udev rule)", devicePath)
		}
		return false, fmt.Sprintf("failed to open TPM %s: %v", devicePath, err)
	}
	_ = tpm.Close()
	return true, fmt.Sprintf("TPM 2.0 ready (%s)", devicePath)
}

// TPM2NativeBackend stores non-exportable hardware keys bound to the Linux TPM 2.0 SRK
// in TSS2 PRIVATE KEY PEM format (interoperable with ssh-tpm-agent).
type TPM2NativeBackend struct {
	mu         sync.Mutex
	keysDir    string
	devicePath string
	openTPM    TPMOpener
}

// NewTPM2NativeBackend creates a TPM 2.0 hardware signing backend.
func NewTPM2NativeBackend(keysDir string) *TPM2NativeBackend {
	return &TPM2NativeBackend{
		keysDir:    keysDir,
		devicePath: defaultTPMDevice,
		openTPM:    defaultTPMOpener(defaultTPMDevice),
	}
}

func (b *TPM2NativeBackend) Type() config.BackendType { return config.BackendTPM2Native }

func (b *TPM2NativeBackend) Available(_ context.Context) (bool, string) {
	return checkTPMAvailable(b.devicePath, b.openTPM)
}

func (b *TPM2NativeBackend) SupportedAlgorithms() []string {
	return []string{AlgoECDSAP256, AlgoRSA2048}
}

func (b *TPM2NativeBackend) SupportsImport() bool { return false }

func (b *TPM2NativeBackend) keyPath(keyID string) string {
	return filepath.Join(b.keysDir, keyID+".tpm")
}

func (b *TPM2NativeBackend) Generate(_ context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	var alg tpm2.TPMAlgID
	var bits int
	switch opts.Algorithm {
	case "", AlgoECDSAP256:
		alg = tpm2.TPMAlgECC
		bits = 256
	case AlgoRSA2048:
		alg = tpm2.TPMAlgRSA
		bits = 2048
	default:
		return nil, false, fmt.Errorf("TPM 2.0 native signing supports %s or %s, got %q", AlgoECDSAP256, AlgoRSA2048, opts.Algorithm)
	}

	tpm, err := b.openTPM()
	if err != nil {
		return nil, false, fmt.Errorf("open TPM: %w", err)
	}
	defer tpm.Close()

	var kfOpts []keyfile.TPMKeyOption
	if opts.Comment != "" {
		kfOpts = append(kfOpts, keyfile.WithDescription(opts.Comment))
	}
	hasPIN := len(opts.PIN) > 0
	if hasPIN {
		kfOpts = append(kfOpts, keyfile.WithUserAuth(opts.PIN))
	}

	tpmKey, err := keyfile.NewLoadableKey(tpm, alg, bits, nil, kfOpts...)
	if err != nil {
		return nil, false, fmt.Errorf("TPM2 create loadable key: %w", err)
	}

	cryptoPub, err := tpmKey.PublicKey()
	if err != nil {
		return nil, false, fmt.Errorf("extract TPM public key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(cryptoPub)
	if err != nil {
		return nil, false, fmt.Errorf("convert TPM public key to SSH format: %w", err)
	}

	if err := config.AtomicWriteFile(b.keyPath(keyID), tpmKey.Bytes(), 0o600); err != nil {
		return nil, false, fmt.Errorf("save TPM keyfile: %w", err)
	}
	return sshPub, hasPIN, nil
}

func (b *TPM2NativeBackend) Import(_ context.Context, _ string, _ any, _ ImportOptions) (ssh.PublicKey, bool, error) {
	return nil, false, errors.New("native TPM 2.0 keys are generated inside hardware and cannot be imported; use 'tpm2-sealed' or 'secret-service' to import existing keys")
}

func (b *TPM2NativeBackend) Delete(_ context.Context, keyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := os.Remove(b.keyPath(keyID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (b *TPM2NativeBackend) Sign(_ context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	blob, err := os.ReadFile(b.keyPath(keyID))
	if err != nil {
		return nil, fmt.Errorf("read TPM keyfile: %w", err)
	}
	tpmKey, err := keyfile.Decode(blob)
	if err != nil {
		return nil, fmt.Errorf("decode TPM keyfile: %w", err)
	}

	tpm, err := b.openTPM()
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer tpm.Close()

	signer, err := tpmKey.Signer(tpm, nil, opts.PIN)
	if err != nil {
		return nil, fmt.Errorf("initialize TPM signer: %w", err)
	}
	return SignWithCryptoSigner(signer, data, opts.Flags)
}

// TPM2SealedBackend seals Ed25519/ECDSA/RSA private key material to the TPM 2.0 SRK.
// Keys remain hardware-bound at rest and are unsealed into mlock'd memory only for signing.
type TPM2SealedBackend struct {
	mu         sync.Mutex
	keysDir    string
	devicePath string
	openTPM    TPMOpener
}

// NewTPM2SealedBackend creates a TPM-sealed key backend.
func NewTPM2SealedBackend(keysDir string) *TPM2SealedBackend {
	return &TPM2SealedBackend{
		keysDir:    keysDir,
		devicePath: defaultTPMDevice,
		openTPM:    defaultTPMOpener(defaultTPMDevice),
	}
}

func (b *TPM2SealedBackend) Type() config.BackendType { return config.BackendTPM2Sealed }

func (b *TPM2SealedBackend) Available(_ context.Context) (bool, string) {
	ok, msg := checkTPMAvailable(b.devicePath, b.openTPM)
	if ok {
		return true, fmt.Sprintf("TPM 2.0 sealed Ed25519 ready (%s)", b.devicePath)
	}
	return false, msg
}

func (b *TPM2SealedBackend) SupportedAlgorithms() []string {
	return []string{AlgoEd25519, AlgoECDSAP256, AlgoRSA4096}
}

func (b *TPM2SealedBackend) SupportsImport() bool { return true }

func (b *TPM2SealedBackend) keyPath(keyID string) string {
	return filepath.Join(b.keysDir, keyID+".tpm.sealed")
}

func (b *TPM2SealedBackend) Generate(_ context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	signer, err := GenerateSoftwareKey(opts.Algorithm)
	if err != nil {
		return nil, false, err
	}
	return b.sealKey(keyID, signer, opts.Comment, opts.PIN)
}

func (b *TPM2SealedBackend) Import(_ context.Context, keyID string, rawPrivateKey any, opts ImportOptions) (ssh.PublicKey, bool, error) {
	signer, ok := rawPrivateKey.(crypto.Signer)
	if !ok {
		return nil, false, fmt.Errorf("unsupported private key type %T", rawPrivateKey)
	}
	return b.sealKey(keyID, signer, opts.Comment, opts.PIN)
}

func (b *TPM2SealedBackend) sealKey(keyID string, signer crypto.Signer, comment string, pin []byte) (ssh.PublicKey, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	sshPub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, false, err
	}

	pemBytes, err := MarshalPrivateKeyPEM(signer, comment)
	if err != nil {
		return nil, false, err
	}
	defer memsec.Wipe(pemBytes)

	tpm, err := b.openTPM()
	if err != nil {
		return nil, false, fmt.Errorf("open TPM: %w", err)
	}
	defer tpm.Close()

	var kfOpts []keyfile.TPMKeyOption
	if comment != "" {
		kfOpts = append(kfOpts, keyfile.WithDescription(comment))
	}
	hasPIN := len(pin) > 0
	if hasPIN {
		kfOpts = append(kfOpts, keyfile.WithUserAuth(pin))
	}

	sealed, err := keyfile.NewSealedData(tpm, pemBytes, nil, kfOpts...)
	if err != nil {
		return nil, false, fmt.Errorf("TPM2 seal private key: %w", err)
	}
	if err := config.AtomicWriteFile(b.keyPath(keyID), sealed.Bytes(), 0o600); err != nil {
		return nil, false, fmt.Errorf("save TPM sealed keyfile: %w", err)
	}
	return sshPub, hasPIN, nil
}

func (b *TPM2SealedBackend) Delete(_ context.Context, keyID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := os.Remove(b.keyPath(keyID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (b *TPM2SealedBackend) Sign(_ context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	blob, err := os.ReadFile(b.keyPath(keyID))
	if err != nil {
		return nil, fmt.Errorf("read TPM sealed keyfile: %w", err)
	}
	sealed, err := keyfile.Decode(blob)
	if err != nil {
		return nil, fmt.Errorf("decode TPM sealed keyfile: %w", err)
	}

	tpm, err := b.openTPM()
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer tpm.Close()

	unsealed, err := keyfile.UnsealData(tpm, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("TPM2 unseal key: %w", err)
	}
	defer memsec.Wipe(unsealed)

	return SignWithPEMBytes(unsealed, data, opts.Flags)
}
