//go:build darwin

package auth

import (
	"context"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

const (
	// LAPolicyDeviceOwnerAuthentication allows Touch ID, Apple Watch, or macOS login password fallback.
	laPolicyDeviceOwnerAuthentication int64 = 2
)

var (
	laOnce  sync.Once
	laErr   error
	clsLA   objc.Class
	clsNSSt objc.Class

	selAlloc              objc.SEL
	selInit               objc.SEL
	selRelease            objc.SEL
	selInvalidate         objc.SEL
	selStringWithUTF8     objc.SEL
	selCanEvaluatePolicy  objc.SEL
	selEvaluatePolicy     objc.SEL
	selLocalizedDesc      objc.SEL
	selUTF8String         objc.SEL
)

func loadLocalAuth() error {
	laOnce.Do(func() {
		if _, err := purego.Dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
			laErr = fmt.Errorf("dlopen Foundation: %w", err)
			return
		}
		if _, err := purego.Dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
			laErr = fmt.Errorf("dlopen LocalAuthentication: %w", err)
			return
		}
		clsLA = objc.GetClass("LAContext")
		clsNSSt = objc.GetClass("NSString")
		if clsLA == 0 || clsNSSt == 0 {
			laErr = fmt.Errorf("failed to resolve LAContext or NSString Objective-C classes")
			return
		}

		selAlloc = objc.RegisterName("alloc")
		selInit = objc.RegisterName("init")
		selRelease = objc.RegisterName("release")
		selInvalidate = objc.RegisterName("invalidate")
		selStringWithUTF8 = objc.RegisterName("stringWithUTF8String:")
		selCanEvaluatePolicy = objc.RegisterName("canEvaluatePolicy:error:")
		selEvaluatePolicy = objc.RegisterName("evaluatePolicy:localizedReason:reply:")
		selLocalizedDesc = objc.RegisterName("localizedDescription")
		selUTF8String = objc.RegisterName("UTF8String")
	})
	return laErr
}

// LocalAuthVerifier triggers macOS Touch ID / Apple Watch / Password verification
// via LocalAuthentication.framework using purego/objc (zero CGO).
type LocalAuthVerifier struct{}

// NewLocalAuthVerifier creates a macOS LocalAuthentication verifier.
func NewLocalAuthVerifier() *LocalAuthVerifier {
	return &LocalAuthVerifier{}
}

func (l *LocalAuthVerifier) Name() string      { return "local-authentication" }
func (l *LocalAuthVerifier) SupportsPIN() bool { return false }

func (l *LocalAuthVerifier) Available(_ context.Context) (bool, string) {
	if err := loadLocalAuth(); err != nil {
		return false, err.Error()
	}
	laCtx := objc.Send[objc.ID](objc.Send[objc.ID](objc.ID(clsLA), selAlloc), selInit)
	if laCtx == 0 {
		return false, "failed to allocate LAContext"
	}
	defer objc.Send[struct{}](laCtx, selRelease)

	var nsErr objc.ID
	canEval := objc.Send[bool](laCtx, selCanEvaluatePolicy, laPolicyDeviceOwnerAuthentication, uintptr(unsafe.Pointer(&nsErr)))
	if !canEval {
		return false, "LocalAuthentication policy cannot be evaluated (biometrics/password unavailable)"
	}
	return true, "macOS LocalAuthentication ready (Touch ID / Apple Watch / Password)"
}

func (l *LocalAuthVerifier) Verify(ctx context.Context, sc SignContext) (*Result, error) {
	if err := loadLocalAuth(); err != nil {
		return nil, err
	}

	laCtx := objc.Send[objc.ID](objc.Send[objc.ID](objc.ID(clsLA), selAlloc), selInit)
	if laCtx == 0 {
		return nil, fmt.Errorf("failed to allocate LAContext")
	}

	reason := objc.Send[objc.ID](objc.ID(clsNSSt), selStringWithUTF8, sc.ReasonSingleLine())

	type evalResult struct {
		ok  bool
		err string
	}
	resCh := make(chan evalResult, 1)

	block := objc.NewBlock(func(_ objc.Block, success bool, nsErr objc.ID) {
		var errMsg string
		if !success && nsErr != 0 {
			desc := objc.Send[objc.ID](nsErr, selLocalizedDesc)
			if desc != 0 {
				errMsg = objc.Send[string](desc, selUTF8String)
			}
		}
		select {
		case resCh <- evalResult{ok: success, err: errMsg}:
		default:
		}
	})

	objc.Send[struct{}](laCtx, selEvaluatePolicy, laPolicyDeviceOwnerAuthentication, reason, block)

	select {
	case <-ctx.Done():
		objc.Send[struct{}](laCtx, selInvalidate)
		objc.Send[struct{}](laCtx, selRelease)
		return nil, ErrTimedOut
	case r := <-resCh:
		if !r.ok {
			objc.Send[struct{}](laCtx, selRelease)
			if r.err != "" {
				return &Result{Approved: false, Verifier: l.Name()}, fmt.Errorf("%w: %s", ErrDenied, r.err)
			}
			return &Result{Approved: false, Verifier: l.Name()}, ErrDenied
		}
		return &Result{
			Approved: true,
			Verifier: l.Name(),
			AuthCtx:  uintptr(laCtx),
			Cleanup: func() {
				objc.Send[struct{}](laCtx, selRelease)
			},
		}, nil
	}
}

// DefaultPlatformVerifier builds the macOS identity verification chain.
func DefaultPlatformVerifier(timeout time.Duration, guiModal Verifier, _ func(SignContext, bool)) *ChainVerifier {
	var chain []Verifier
	chain = append(chain, NewLocalAuthVerifier())
	if guiModal != nil {
		chain = append(chain, guiModal)
	}
	return NewChainVerifier(timeout, chain...)
}
