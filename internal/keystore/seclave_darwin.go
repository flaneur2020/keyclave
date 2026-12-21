//go:build darwin

package keystore

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
)

const seclaveTagPrefix = "io.keyclave.seclave."

// SecureEnclaveBackend manages hardware-backed non-exportable ECDSA P-256 SSH keys
// inside the Apple Secure Enclave via Security.framework (purego, no CGO).
type SecureEnclaveBackend struct{}

// NewSecureEnclaveBackend creates a macOS Secure Enclave backend.
func NewSecureEnclaveBackend() *SecureEnclaveBackend {
	return &SecureEnclaveBackend{}
}

func (b *SecureEnclaveBackend) Type() config.BackendType { return config.BackendSecureEnclave }

func (b *SecureEnclaveBackend) Available(_ context.Context) (bool, string) {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return false, fmt.Sprintf("macOS Security.framework unavailable: %v", err)
	}
	// Probe Data Protection Keychain access with a non-mutating query.
	query := f.newDict()
	defer f.CFRelease(query)
	tag := f.cfData([]byte(seclaveTagPrefix + "__probe__"))
	defer f.CFRelease(tag)

	f.CFDictionarySetValue(query, f.kSecClass, f.kSecClassKey)
	f.CFDictionarySetValue(query, f.kSecAttrTokenID, f.kSecAttrTokenIDSecureEnclave)
	f.CFDictionarySetValue(query, f.kSecAttrApplicationTag, tag)
	f.CFDictionarySetValue(query, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
	f.CFDictionarySetValue(query, f.kSecReturnRef, f.kCFBooleanTrue)

	var res uintptr
	status := f.SecItemCopyMatching(query, &res)
	if res != 0 {
		f.CFRelease(res)
	}
	if status == errSecMissingEntitlement {
		return false, "Secure Enclave requires a code-signed .app bundle with keychain-access-groups entitlement (OSStatus -34018); falling back to macOS Keychain"
	}
	if status == errSecSuccess || status == errSecItemNotFound {
		return true, "Apple Secure Enclave ready (ECDSA P-256 hardware signing)"
	}
	return false, fmt.Sprintf("Secure Enclave probe returned OSStatus %d", status)
}

func (b *SecureEnclaveBackend) SupportedAlgorithms() []string {
	return []string{AlgoECDSAP256}
}

func (b *SecureEnclaveBackend) SupportsImport() bool { return false }

func (b *SecureEnclaveBackend) Generate(_ context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	if opts.Algorithm != "" && opts.Algorithm != AlgoECDSAP256 {
		return nil, false, fmt.Errorf("Secure Enclave only supports %s, got %q", AlgoECDSAP256, opts.Algorithm)
	}
	f, err := loadDarwinFrameworks()
	if err != nil {
		return nil, false, err
	}

	flags := kSecAccessControlPrivateKeyUsage
	if opts.Policy.Mode != config.ApprovalNotifyOnly && opts.Policy.Mode != config.ApprovalNothing {
		flags |= kSecAccessControlUserPresence
	}
	var cfErr uintptr
	acl := f.SecAccessControlCreateWithFlags(0, f.kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfErr)
	if acl == 0 {
		defer func() {
			if cfErr != 0 {
				f.CFRelease(cfErr)
			}
		}()
		return nil, false, fmt.Errorf("SecAccessControlCreateWithFlags: %s", f.cfErrorString(cfErr))
	}
	defer f.CFRelease(acl)

	privAttrs := f.newDict()
	defer f.CFRelease(privAttrs)
	tag := f.cfData([]byte(seclaveTagPrefix + keyID))
	defer f.CFRelease(tag)
	label := f.cfString("Keyclave Secure Enclave Key: " + opts.Name)
	defer f.CFRelease(label)

	f.CFDictionarySetValue(privAttrs, f.kSecAttrIsPermanent, f.kCFBooleanTrue)
	f.CFDictionarySetValue(privAttrs, f.kSecAttrApplicationTag, tag)
	f.CFDictionarySetValue(privAttrs, f.kSecAttrLabel, label)
	f.CFDictionarySetValue(privAttrs, f.kSecAttrAccessControl, acl)

	params := f.newDict()
	defer f.CFRelease(params)
	keySize := f.cfNumber32(256)
	defer f.CFRelease(keySize)

	f.CFDictionarySetValue(params, f.kSecAttrKeyType, f.kSecAttrKeyTypeECSECPrimeRandom)
	f.CFDictionarySetValue(params, f.kSecAttrKeySizeInBits, keySize)
	f.CFDictionarySetValue(params, f.kSecAttrTokenID, f.kSecAttrTokenIDSecureEnclave)
	f.CFDictionarySetValue(params, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
	f.CFDictionarySetValue(params, f.kSecPrivateKeyAttrs, privAttrs)

	cfErr = 0
	privKey := f.SecKeyCreateRandomKey(params, &cfErr)
	if privKey == 0 {
		defer func() {
			if cfErr != 0 {
				f.CFRelease(cfErr)
			}
		}()
		return nil, false, fmt.Errorf("SecKeyCreateRandomKey: %s", f.cfErrorString(cfErr))
	}
	defer f.CFRelease(privKey)

	pubKeyRef := f.SecKeyCopyPublicKey(privKey)
	if pubKeyRef == 0 {
		return nil, false, errors.New("SecKeyCopyPublicKey returned nil")
	}
	defer f.CFRelease(pubKeyRef)

	cfErr = 0
	extData := f.SecKeyCopyExternalRepresentation(pubKeyRef, &cfErr)
	if extData == 0 {
		defer func() {
			if cfErr != 0 {
				f.CFRelease(cfErr)
			}
		}()
		return nil, false, fmt.Errorf("SecKeyCopyExternalRepresentation: %s", f.cfErrorString(cfErr))
	}
	defer f.CFRelease(extData)

	rawPub := f.goBytes(extData)
	sshPub, err := parseUncompressedP256SSHPublicKey(rawPub)
	if err != nil {
		return nil, false, err
	}
	return sshPub, false, nil
}

func (b *SecureEnclaveBackend) Import(_ context.Context, _ string, _ any, _ ImportOptions) (ssh.PublicKey, bool, error) {
	return nil, false, errors.New("Secure Enclave keys are generated inside hardware and cannot be imported; use 'macos-keychain' to import existing keys")
}

func (b *SecureEnclaveBackend) Delete(_ context.Context, keyID string) error {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return err
	}
	query := f.newDict()
	defer f.CFRelease(query)
	tag := f.cfData([]byte(seclaveTagPrefix + keyID))
	defer f.CFRelease(tag)

	f.CFDictionarySetValue(query, f.kSecClass, f.kSecClassKey)
	f.CFDictionarySetValue(query, f.kSecAttrTokenID, f.kSecAttrTokenIDSecureEnclave)
	f.CFDictionarySetValue(query, f.kSecAttrApplicationTag, tag)
	f.CFDictionarySetValue(query, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)

	status := f.SecItemDelete(query)
	if status == errSecItemNotFound {
		return nil
	}
	return osStatusError("SecItemDelete", status)
}

func (b *SecureEnclaveBackend) Sign(_ context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return nil, err
	}
	query := f.newDict()
	defer f.CFRelease(query)
	tag := f.cfData([]byte(seclaveTagPrefix + keyID))
	defer f.CFRelease(tag)

	f.CFDictionarySetValue(query, f.kSecClass, f.kSecClassKey)
	f.CFDictionarySetValue(query, f.kSecAttrTokenID, f.kSecAttrTokenIDSecureEnclave)
	f.CFDictionarySetValue(query, f.kSecAttrApplicationTag, tag)
	f.CFDictionarySetValue(query, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
	f.CFDictionarySetValue(query, f.kSecMatchLimit, f.kSecMatchLimitOne)
	f.CFDictionarySetValue(query, f.kSecReturnRef, f.kCFBooleanTrue)
	if laCtx, ok := opts.AuthCtx.(uintptr); ok && laCtx != 0 {
		f.CFDictionarySetValue(query, f.kSecUseAuthenticationContext, laCtx)
	}

	var privKey uintptr
	if status := f.SecItemCopyMatching(query, &privKey); status != errSecSuccess {
		return nil, osStatusError("SecItemCopyMatching", status)
	}
	defer f.CFRelease(privKey)

	cfPayload := f.cfData(data)
	defer f.CFRelease(cfPayload)

	var cfErr uintptr
	cfSig := f.SecKeyCreateSignature(privKey, f.kSecKeyAlgorithmECDSASignatureMessageX962SHA256, cfPayload, &cfErr)
	if cfSig == 0 {
		defer func() {
			if cfErr != 0 {
				f.CFRelease(cfErr)
			}
		}()
		return nil, fmt.Errorf("SecKeyCreateSignature: %s", f.cfErrorString(cfErr))
	}
	defer f.CFRelease(cfSig)

	return ECDSADERToSSHSignature(AlgoECDSAP256, f.goBytes(cfSig))
}

func parseUncompressedP256SSHPublicKey(raw []byte) (ssh.PublicKey, error) {
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("unexpected Secure Enclave P-256 public key format (len=%d)", len(raw))
	}
	// Validate curve point using crypto/ecdh.
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, fmt.Errorf("invalid P-256 public key point: %w", err)
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(raw[1:33]),
		Y:     new(big.Int).SetBytes(raw[33:65]),
	}
	return ssh.NewPublicKey(pub)
}
