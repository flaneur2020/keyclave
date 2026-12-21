//go:build darwin

package keystore

import (
	"context"
	"crypto"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/flaneur2020/keyclave/internal/config"
	"github.com/flaneur2020/keyclave/internal/memsec"
)

const macKeychainService = "io.keyclave.keys"

// MacOSKeychainBackend stores SSH private keys (Ed25519, ECDSA, RSA, imported keys)
// in the macOS Data Protection Keychain (with automatic fallback to Login Keychain
// on unsigned local builds).
type MacOSKeychainBackend struct{}

// NewMacOSKeychainBackend creates a macOS Keychain backend.
func NewMacOSKeychainBackend() *MacOSKeychainBackend {
	return &MacOSKeychainBackend{}
}

func (b *MacOSKeychainBackend) Type() config.BackendType { return config.BackendMacOSKeychain }

func (b *MacOSKeychainBackend) Available(_ context.Context) (bool, string) {
	if _, err := loadDarwinFrameworks(); err != nil {
		return false, fmt.Sprintf("macOS Security.framework unavailable: %v", err)
	}
	return true, "macOS Keychain ready (supports Ed25519, ECDSA, RSA & key import)"
}

func (b *MacOSKeychainBackend) SupportedAlgorithms() []string {
	return []string{AlgoEd25519, AlgoECDSAP256, AlgoECDSAP384, AlgoRSA4096}
}

func (b *MacOSKeychainBackend) SupportsImport() bool { return true }

func (b *MacOSKeychainBackend) Generate(_ context.Context, keyID string, opts GenerateOptions) (ssh.PublicKey, bool, error) {
	signer, err := GenerateSoftwareKey(opts.Algorithm)
	if err != nil {
		return nil, false, err
	}
	return b.storeKey(keyID, signer, opts.Name, opts.Comment, opts.Policy)
}

func (b *MacOSKeychainBackend) Import(_ context.Context, keyID string, rawPrivateKey any, opts ImportOptions) (ssh.PublicKey, bool, error) {
	signer, ok := rawPrivateKey.(crypto.Signer)
	if !ok {
		return nil, false, fmt.Errorf("unsupported private key type %T", rawPrivateKey)
	}
	return b.storeKey(keyID, signer, opts.Name, opts.Comment, opts.Policy)
}

func (b *MacOSKeychainBackend) storeKey(keyID string, signer crypto.Signer, name, comment string, policy config.ApprovalPolicy) (ssh.PublicKey, bool, error) {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return nil, false, err
	}
	sshPub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return nil, false, err
	}
	pemBytes, err := MarshalPrivateKeyPEM(signer, comment)
	if err != nil {
		return nil, false, err
	}
	defer memsec.Wipe(pemBytes)

	// Try Data Protection Keychain first; fall back to Login Keychain if unsigned (-34018).
	status := b.addItem(f, keyID, name, pemBytes, policy, true)
	if status == errSecMissingEntitlement {
		status = b.addItem(f, keyID, name, pemBytes, policy, false)
	}
	if status != errSecSuccess {
		return nil, false, osStatusError("SecItemAdd", status)
	}
	return sshPub, false, nil
}

func (b *MacOSKeychainBackend) addItem(f *darwinFrameworks, keyID, name string, pemBytes []byte, policy config.ApprovalPolicy, dataProtection bool) int32 {
	attrs := f.newDict()
	defer f.CFRelease(attrs)
	svc := f.cfString(macKeychainService)
	defer f.CFRelease(svc)
	acct := f.cfString(keyID)
	defer f.CFRelease(acct)
	label := f.cfString("Keyclave Key: " + name)
	defer f.CFRelease(label)
	val := f.cfData(pemBytes)
	defer f.CFRelease(val)

	f.CFDictionarySetValue(attrs, f.kSecClass, f.kSecClassGenericPassword)
	f.CFDictionarySetValue(attrs, f.kSecAttrService, svc)
	f.CFDictionarySetValue(attrs, f.kSecAttrAccount, acct)
	f.CFDictionarySetValue(attrs, f.kSecAttrLabel, label)
	f.CFDictionarySetValue(attrs, f.kSecValueData, val)

	if dataProtection {
		f.CFDictionarySetValue(attrs, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
		if policy.Mode != config.ApprovalNotifyOnly && policy.Mode != config.ApprovalNothing {
			var cfErr uintptr
			acl := f.SecAccessControlCreateWithFlags(0, f.kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlUserPresence, &cfErr)
			if cfErr != 0 {
				f.CFRelease(cfErr)
			}
			if acl != 0 {
				defer f.CFRelease(acl)
				f.CFDictionarySetValue(attrs, f.kSecAttrAccessControl, acl)
			}
		}
	}

	return f.SecItemAdd(attrs, nil)
}

func (b *MacOSKeychainBackend) Delete(_ context.Context, keyID string) error {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return err
	}
	// Attempt deletion from both Data Protection and Login keychains.
	st1 := b.deleteItem(f, keyID, true)
	st2 := b.deleteItem(f, keyID, false)
	if st1 == errSecSuccess || st2 == errSecSuccess ||
		(st1 == errSecItemNotFound && st2 == errSecItemNotFound) ||
		(st1 == errSecMissingEntitlement && st2 == errSecItemNotFound) {
		return nil
	}
	return osStatusError("SecItemDelete", st2)
}

func (b *MacOSKeychainBackend) deleteItem(f *darwinFrameworks, keyID string, dataProtection bool) int32 {
	query := f.newDict()
	defer f.CFRelease(query)
	svc := f.cfString(macKeychainService)
	defer f.CFRelease(svc)
	acct := f.cfString(keyID)
	defer f.CFRelease(acct)

	f.CFDictionarySetValue(query, f.kSecClass, f.kSecClassGenericPassword)
	f.CFDictionarySetValue(query, f.kSecAttrService, svc)
	f.CFDictionarySetValue(query, f.kSecAttrAccount, acct)
	if dataProtection {
		f.CFDictionarySetValue(query, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
	}
	return f.SecItemDelete(query)
}

func (b *MacOSKeychainBackend) Sign(_ context.Context, keyID string, data []byte, opts SignOptions) (*ssh.Signature, error) {
	f, err := loadDarwinFrameworks()
	if err != nil {
		return nil, err
	}
	pemBytes, status := b.fetchItem(f, keyID, opts.AuthCtx, true)
	if status == errSecMissingEntitlement || status == errSecItemNotFound {
		pemBytes, status = b.fetchItem(f, keyID, opts.AuthCtx, false)
	}
	if status != errSecSuccess {
		return nil, osStatusError("SecItemCopyMatching", status)
	}
	defer memsec.Wipe(pemBytes)

	return SignWithPEMBytes(pemBytes, data, opts.Flags)
}

func (b *MacOSKeychainBackend) fetchItem(f *darwinFrameworks, keyID string, authCtx any, dataProtection bool) ([]byte, int32) {
	query := f.newDict()
	defer f.CFRelease(query)
	svc := f.cfString(macKeychainService)
	defer f.CFRelease(svc)
	acct := f.cfString(keyID)
	defer f.CFRelease(acct)

	f.CFDictionarySetValue(query, f.kSecClass, f.kSecClassGenericPassword)
	f.CFDictionarySetValue(query, f.kSecAttrService, svc)
	f.CFDictionarySetValue(query, f.kSecAttrAccount, acct)
	f.CFDictionarySetValue(query, f.kSecMatchLimit, f.kSecMatchLimitOne)
	f.CFDictionarySetValue(query, f.kSecReturnData, f.kCFBooleanTrue)
	if dataProtection {
		f.CFDictionarySetValue(query, f.kSecUseDataProtectionKeychain, f.kCFBooleanTrue)
	}
	if laCtx, ok := authCtx.(uintptr); ok && laCtx != 0 {
		f.CFDictionarySetValue(query, f.kSecUseAuthenticationContext, laCtx)
	}

	var cfData uintptr
	status := f.SecItemCopyMatching(query, &cfData)
	if status != errSecSuccess {
		return nil, status
	}
	defer f.CFRelease(cfData)
	return f.goBytes(cfData), errSecSuccess
}
