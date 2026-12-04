//go:build darwin

package keystore

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	kCFStringEncodingUTF8 = 0x08000100
	kCFNumberSInt32Type   = 3

	// SecAccessControlCreateFlags
	kSecAccessControlUserPresence       uintptr = 1 << 0
	kSecAccessControlBiometryCurrentSet uintptr = 1 << 3
	kSecAccessControlPrivateKeyUsage    uintptr = 1 << 30

	// Common OSStatus codes
	errSecSuccess            int32 = 0
	errSecItemNotFound       int32 = -25300
	errSecDuplicateItem      int32 = -25299
	errSecAuthFailed         int32 = -25293
	errSecUserCanceled       int32 = -128
	errSecMissingEntitlement int32 = -34018
)

type darwinFrameworks struct {
	// libSystem
	memcpy func(dst unsafe.Pointer, src uintptr, n uintptr)

	// CoreFoundation
	CFRelease                 func(cf uintptr)
	CFStringCreateWithCString func(alloc uintptr, cStr string, encoding uint32) uintptr
	CFStringGetCString        func(str uintptr, buf *byte, bufSize int, encoding uint32) bool
	CFDataCreate              func(alloc uintptr, bytes *byte, length int) uintptr
	CFDataGetBytePtr          func(data uintptr) uintptr
	CFDataGetLength           func(data uintptr) int
	CFNumberCreate            func(alloc uintptr, theType int, valuePtr unsafe.Pointer) uintptr
	CFDictionaryCreateMutable func(alloc uintptr, capacity int, keyCallbacks, valCallbacks uintptr) uintptr
	CFDictionarySetValue      func(dict, key, val uintptr)
	CFErrorCopyDescription    func(err uintptr) uintptr

	kCFBooleanTrue                  uintptr
	kCFBooleanFalse                 uintptr
	kCFTypeDictionaryKeyCallBacks   uintptr
	kCFTypeDictionaryValueCallBacks uintptr

	// Security.framework
	SecKeyCreateRandomKey           func(params uintptr, errOut *uintptr) uintptr
	SecKeyCopyPublicKey             func(key uintptr) uintptr
	SecKeyCopyExternalRepresentation func(key uintptr, errOut *uintptr) uintptr
	SecKeyCreateSignature           func(key, algo, dataToSign uintptr, errOut *uintptr) uintptr
	SecAccessControlCreateWithFlags func(alloc, protection, flags uintptr, errOut *uintptr) uintptr
	SecItemAdd                      func(attrs uintptr, result *uintptr) int32
	SecItemCopyMatching             func(query uintptr, result *uintptr) int32
	SecItemDelete                   func(query uintptr) int32

	kSecClass                                     uintptr
	kSecClassKey                                  uintptr
	kSecClassGenericPassword                      uintptr
	kSecAttrKeyType                               uintptr
	kSecAttrKeyTypeECSECPrimeRandom               uintptr
	kSecAttrKeySizeInBits                         uintptr
	kSecAttrTokenID                               uintptr
	kSecAttrTokenIDSecureEnclave                  uintptr
	kSecAttrApplicationTag                        uintptr
	kSecAttrLabel                                 uintptr
	kSecAttrService                               uintptr
	kSecAttrAccount                               uintptr
	kSecAttrIsPermanent                           uintptr
	kSecAttrAccessControl                         uintptr
	kSecAttrAccessibleWhenUnlockedThisDeviceOnly  uintptr
	kSecPrivateKeyAttrs                           uintptr
	kSecValueData                                 uintptr
	kSecReturnRef                                 uintptr
	kSecReturnData                                uintptr
	kSecMatchLimit                                uintptr
	kSecMatchLimitOne                             uintptr
	kSecUseDataProtectionKeychain                 uintptr
	kSecUseAuthenticationContext                  uintptr
	kSecKeyAlgorithmECDSASignatureMessageX962SHA256 uintptr
}

var (
	dfOnce sync.Once
	dfInst *darwinFrameworks
	dfErr  error
)

func loadDarwinFrameworks() (*darwinFrameworks, error) {
	dfOnce.Do(func() {
		sysHandle, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			dfErr = fmt.Errorf("dlopen libSystem: %w", err)
			return
		}
		cfHandle, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			dfErr = fmt.Errorf("dlopen CoreFoundation: %w", err)
			return
		}
		secHandle, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			dfErr = fmt.Errorf("dlopen Security: %w", err)
			return
		}

		f := &darwinFrameworks{}
		purego.RegisterLibFunc(&f.memcpy, sysHandle, "memcpy")
		purego.RegisterLibFunc(&f.CFRelease, cfHandle, "CFRelease")
		purego.RegisterLibFunc(&f.CFStringCreateWithCString, cfHandle, "CFStringCreateWithCString")
		purego.RegisterLibFunc(&f.CFStringGetCString, cfHandle, "CFStringGetCString")
		purego.RegisterLibFunc(&f.CFDataCreate, cfHandle, "CFDataCreate")
		purego.RegisterLibFunc(&f.CFDataGetBytePtr, cfHandle, "CFDataGetBytePtr")
		purego.RegisterLibFunc(&f.CFDataGetLength, cfHandle, "CFDataGetLength")
		purego.RegisterLibFunc(&f.CFNumberCreate, cfHandle, "CFNumberCreate")
		purego.RegisterLibFunc(&f.CFDictionaryCreateMutable, cfHandle, "CFDictionaryCreateMutable")
		purego.RegisterLibFunc(&f.CFDictionarySetValue, cfHandle, "CFDictionarySetValue")
		purego.RegisterLibFunc(&f.CFErrorCopyDescription, cfHandle, "CFErrorCopyDescription")

		deref := func(h uintptr, sym string) (uintptr, error) {
			p, err := purego.Dlsym(h, sym)
			if err != nil {
				return 0, fmt.Errorf("dlsym %s: %w", sym, err)
			}
			var val uintptr
			f.memcpy(unsafe.Pointer(&val), p, unsafe.Sizeof(val))
			return val, nil
		}
		addr := func(h uintptr, sym string) (uintptr, error) {
			p, err := purego.Dlsym(h, sym)
			if err != nil {
				return 0, fmt.Errorf("dlsym %s: %w", sym, err)
			}
			return p, nil
		}

		mustDeref := func(h uintptr, sym string, dst *uintptr) bool {
			v, err := deref(h, sym)
			if err != nil {
				dfErr = err
				return false
			}
			*dst = v
			return true
		}

		if !mustDeref(cfHandle, "kCFBooleanTrue", &f.kCFBooleanTrue) ||
			!mustDeref(cfHandle, "kCFBooleanFalse", &f.kCFBooleanFalse) {
			return
		}
		if f.kCFTypeDictionaryKeyCallBacks, err = addr(cfHandle, "kCFTypeDictionaryKeyCallBacks"); err != nil {
			dfErr = err
			return
		}
		if f.kCFTypeDictionaryValueCallBacks, err = addr(cfHandle, "kCFTypeDictionaryValueCallBacks"); err != nil {
			dfErr = err
			return
		}

		purego.RegisterLibFunc(&f.SecKeyCreateRandomKey, secHandle, "SecKeyCreateRandomKey")
		purego.RegisterLibFunc(&f.SecKeyCopyPublicKey, secHandle, "SecKeyCopyPublicKey")
		purego.RegisterLibFunc(&f.SecKeyCopyExternalRepresentation, secHandle, "SecKeyCopyExternalRepresentation")
		purego.RegisterLibFunc(&f.SecKeyCreateSignature, secHandle, "SecKeyCreateSignature")
		purego.RegisterLibFunc(&f.SecAccessControlCreateWithFlags, secHandle, "SecAccessControlCreateWithFlags")
		purego.RegisterLibFunc(&f.SecItemAdd, secHandle, "SecItemAdd")
		purego.RegisterLibFunc(&f.SecItemCopyMatching, secHandle, "SecItemCopyMatching")
		purego.RegisterLibFunc(&f.SecItemDelete, secHandle, "SecItemDelete")

		secSyms := []struct {
			name string
			dst  *uintptr
		}{
			{"kSecClass", &f.kSecClass},
			{"kSecClassKey", &f.kSecClassKey},
			{"kSecClassGenericPassword", &f.kSecClassGenericPassword},
			{"kSecAttrKeyType", &f.kSecAttrKeyType},
			{"kSecAttrKeyTypeECSECPrimeRandom", &f.kSecAttrKeyTypeECSECPrimeRandom},
			{"kSecAttrKeySizeInBits", &f.kSecAttrKeySizeInBits},
			{"kSecAttrTokenID", &f.kSecAttrTokenID},
			{"kSecAttrTokenIDSecureEnclave", &f.kSecAttrTokenIDSecureEnclave},
			{"kSecAttrApplicationTag", &f.kSecAttrApplicationTag},
			{"kSecAttrLabel", &f.kSecAttrLabel},
			{"kSecAttrService", &f.kSecAttrService},
			{"kSecAttrAccount", &f.kSecAttrAccount},
			{"kSecAttrIsPermanent", &f.kSecAttrIsPermanent},
			{"kSecAttrAccessControl", &f.kSecAttrAccessControl},
			{"kSecAttrAccessibleWhenUnlockedThisDeviceOnly", &f.kSecAttrAccessibleWhenUnlockedThisDeviceOnly},
			{"kSecPrivateKeyAttrs", &f.kSecPrivateKeyAttrs},
			{"kSecValueData", &f.kSecValueData},
			{"kSecReturnRef", &f.kSecReturnRef},
			{"kSecReturnData", &f.kSecReturnData},
			{"kSecMatchLimit", &f.kSecMatchLimit},
			{"kSecMatchLimitOne", &f.kSecMatchLimitOne},
			{"kSecUseDataProtectionKeychain", &f.kSecUseDataProtectionKeychain},
			{"kSecUseAuthenticationContext", &f.kSecUseAuthenticationContext},
			{"kSecKeyAlgorithmECDSASignatureMessageX962SHA256", &f.kSecKeyAlgorithmECDSASignatureMessageX962SHA256},
		}
		for _, s := range secSyms {
			if !mustDeref(secHandle, s.name, s.dst) {
				return
			}
		}

		dfInst = f
	})
	return dfInst, dfErr
}

func (f *darwinFrameworks) cfString(s string) uintptr {
	return f.CFStringCreateWithCString(0, s, kCFStringEncodingUTF8)
}

func (f *darwinFrameworks) cfData(b []byte) uintptr {
	if len(b) == 0 {
		return f.CFDataCreate(0, nil, 0)
	}
	return f.CFDataCreate(0, &b[0], len(b))
}

func (f *darwinFrameworks) goBytes(cfData uintptr) []byte {
	if cfData == 0 {
		return nil
	}
	n := f.CFDataGetLength(cfData)
	if n <= 0 {
		return nil
	}
	ptr := f.CFDataGetBytePtr(cfData)
	out := make([]byte, n)
	f.memcpy(unsafe.Pointer(&out[0]), ptr, uintptr(n))
	return out
}

func (f *darwinFrameworks) cfNumber32(v int32) uintptr {
	return f.CFNumberCreate(0, kCFNumberSInt32Type, unsafe.Pointer(&v))
}

func (f *darwinFrameworks) newDict() uintptr {
	return f.CFDictionaryCreateMutable(0, 0, f.kCFTypeDictionaryKeyCallBacks, f.kCFTypeDictionaryValueCallBacks)
}

func (f *darwinFrameworks) cfErrorString(cfErr uintptr) string {
	if cfErr == 0 {
		return "unknown Security.framework error"
	}
	desc := f.CFErrorCopyDescription(cfErr)
	if desc == 0 {
		return "Security.framework error"
	}
	defer f.CFRelease(desc)
	buf := make([]byte, 512)
	if f.CFStringGetCString(desc, &buf[0], len(buf), kCFStringEncodingUTF8) {
		for i, c := range buf {
			if c == 0 {
				return string(buf[:i])
			}
		}
	}
	return "Security.framework error"
}

func osStatusError(op string, status int32) error {
	switch status {
	case errSecSuccess:
		return nil
	case errSecItemNotFound:
		return fmt.Errorf("%s: item not found (OSStatus %d)", op, status)
	case errSecUserCanceled:
		return errors.New("authentication canceled by user")
	case errSecAuthFailed:
		return errors.New("authentication failed")
	case errSecMissingEntitlement:
		return fmt.Errorf("%s: missing keychain-access-groups entitlement (OSStatus -34018); sign Keyclave.app with a valid Apple Development/Developer ID certificate", op)
	default:
		return fmt.Errorf("%s failed (OSStatus %d)", op, status)
	}
}
