package policy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/config"
)

type cachedApproval struct {
	expiresAt time.Time // zero means session-scoped until LockAll()
	verifier  string
}

// Evaluation holds the authorization decision for a single sign request.
type Evaluation struct {
	Allowed  bool
	Decision audit.Decision
	Verifier string
	Result   *auth.Result
}

// Engine enforces per-key approval policies, TTL/session caching, and mandatory
// interactive checks for forwarded agent requests.
type Engine struct {
	mu       sync.RWMutex
	verifier *auth.ChainVerifier
	cache    map[string]cachedApproval
	nowFn    func() time.Time
	onLock   []func()
}

// NewEngine creates a Policy Engine backed by the given verifier chain.
func NewEngine(verifier *auth.ChainVerifier) *Engine {
	return &Engine{
		verifier: verifier,
		cache:    make(map[string]cachedApproval),
		nowFn:    time.Now,
	}
}

// OnLock registers a callback invoked whenever LockAll is triggered.
func (e *Engine) OnLock(fn func()) {
	e.mu.Lock()
	e.onLock = append(e.onLock, fn)
	e.mu.Unlock()
}

// LockAll immediately purges all cached TTL and session approvals.
func (e *Engine) LockAll() {
	e.mu.Lock()
	e.cache = make(map[string]cachedApproval)
	cbs := append([]func(){}, e.onLock...)
	e.mu.Unlock()
	for _, fn := range cbs {
		fn()
	}
}

// InvalidateKey clears any cached approval for a single key (e.g., after policy change).
func (e *Engine) InvalidateKey(keyID string) {
	e.mu.Lock()
	delete(e.cache, keyID)
	e.mu.Unlock()
}

// CachedCount returns the number of currently valid cached approvals.
func (e *Engine) CachedCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.nowFn()
	count := 0
	for k, v := range e.cache {
		if !v.expiresAt.IsZero() && now.After(v.expiresAt) {
			delete(e.cache, k)
			continue
		}
		count++
	}
	return count
}

// Evaluate authorizes a signing request according to the key's ApprovalPolicy.
func (e *Engine) Evaluate(ctx context.Context, sc auth.SignContext) (*Evaluation, error) {
	policy := sc.Key.Policy
	if policy.Mode == "" {
		policy.Mode = config.ApprovalAlways
	}

	// Security invariant: forwarded SSH agent requests ALWAYS require interactive verification,
	// regardless of nothing, notify-only, ttl, or session policy.
	// Hardware PIN keys also cannot bypass PIN collection unless PIN isn't required.
	if !sc.IsForwarded && !sc.RequirePIN {
		switch policy.Mode {
		case config.ApprovalNothing:
			return &Evaluation{
				Allowed:  true,
				Decision: audit.DecisionNothing,
				Verifier: "policy:nothing",
			}, nil

		case config.ApprovalNotifyOnly:
			return &Evaluation{
				Allowed:  true,
				Decision: audit.DecisionNotify,
				Verifier: "policy:notify-only",
			}, nil

		case config.ApprovalTTL, config.ApprovalSession:
			if v, ok := e.checkCache(sc.Key.ID); ok {
				return &Evaluation{
					Allowed:  true,
					Decision: audit.DecisionCached,
					Verifier: v.verifier + " (cached)",
				}, nil
			}
		}
	}

	if e.verifier == nil {
		return &Evaluation{
			Allowed:  false,
			Decision: audit.DecisionError,
		}, auth.ErrNoVerifier
	}

	res, err := e.verifier.Verify(ctx, sc)
	if err != nil {
		dec := audit.DecisionError
		switch {
		case errors.Is(err, auth.ErrDenied):
			dec = audit.DecisionDenied
		case errors.Is(err, auth.ErrTimedOut), errors.Is(err, context.DeadlineExceeded):
			dec = audit.DecisionTimedOut
		}
		verifierName := ""
		if res != nil {
			verifierName = res.Verifier
		}
		return &Evaluation{
			Allowed:  false,
			Decision: dec,
			Verifier: verifierName,
		}, err
	}

	if res == nil || !res.Approved {
		return &Evaluation{
			Allowed:  false,
			Decision: audit.DecisionDenied,
		}, auth.ErrDenied
	}

	// Cache approval if policy allows and this was not a forwarded request.
	if !sc.IsForwarded && !sc.RequirePIN {
		switch policy.Mode {
		case config.ApprovalTTL:
			e.setCache(sc.Key.ID, cachedApproval{
				expiresAt: e.nowFn().Add(policy.EffectiveTTL()),
				verifier:  res.Verifier,
			})
		case config.ApprovalSession:
			e.setCache(sc.Key.ID, cachedApproval{
				expiresAt: time.Time{},
				verifier:  res.Verifier,
			})
		}
	}

	return &Evaluation{
		Allowed:  true,
		Decision: audit.DecisionApproved,
		Verifier: res.Verifier,
		Result:   res,
	}, nil
}

func (e *Engine) checkCache(keyID string) (cachedApproval, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.cache[keyID]
	if !ok {
		return cachedApproval{}, false
	}
	if !v.expiresAt.IsZero() && e.nowFn().After(v.expiresAt) {
		delete(e.cache, keyID)
		return cachedApproval{}, false
	}
	return v, true
}

func (e *Engine) setCache(keyID string, v cachedApproval) {
	e.mu.Lock()
	e.cache[keyID] = v
	e.mu.Unlock()
}
