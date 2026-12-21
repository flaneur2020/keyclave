package policy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaneur2020/keyclave/internal/audit"
	"github.com/flaneur2020/keyclave/internal/auth"
	"github.com/flaneur2020/keyclave/internal/config"
)

func TestPolicyModesAndSecurityInvariants(t *testing.T) {
	ctx := context.Background()
	var prompts atomic.Int32
	shouldApprove := true

	mockVerifier := auth.NewCallbackVerifier("mock", true, nil, func(_ context.Context, _ auth.SignContext) (*auth.Result, error) {
		prompts.Add(1)
		if !shouldApprove {
			return &auth.Result{Approved: false, Verifier: "mock"}, auth.ErrDenied
		}
		return &auth.Result{Approved: true, Verifier: "mock"}, nil
	})
	chain := auth.NewChainVerifier(5*time.Second, mockVerifier)
	eng := NewEngine(chain)

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return now }

	// 1. Always mode prompts every time.
	alwaysCtx := auth.SignContext{
		Key: config.KeyMetadata{
			ID:     "k-always",
			Policy: config.ApprovalPolicy{Mode: config.ApprovalAlways},
		},
	}
	for i := 0; i < 2; i++ {
		ev, err := eng.Evaluate(ctx, alwaysCtx)
		if err != nil || !ev.Allowed || ev.Decision != audit.DecisionApproved {
			t.Fatalf("always iter %d failed: ev=%+v err=%v", i, ev, err)
		}
	}
	if prompts.Load() != 2 {
		t.Fatalf("always mode expected 2 prompts, got %d", prompts.Load())
	}

	// 2. TTL mode caches, expires, and respects LockAll.
	prompts.Store(0)
	ttlCtx := auth.SignContext{
		Key: config.KeyMetadata{
			ID:     "k-ttl",
			Policy: config.ApprovalPolicy{Mode: config.ApprovalTTL, TTLSeconds: 60},
		},
	}
	ev1, err := eng.Evaluate(ctx, ttlCtx)
	if err != nil || ev1.Decision != audit.DecisionApproved {
		t.Fatalf("ttl first eval failed: %+v %v", ev1, err)
	}
	ev2, err := eng.Evaluate(ctx, ttlCtx)
	if err != nil || ev2.Decision != audit.DecisionCached {
		t.Fatalf("ttl second eval expected cached, got %+v %v", ev2, err)
	}
	if prompts.Load() != 1 || eng.CachedCount() != 1 {
		t.Fatalf("expected 1 prompt and 1 cached entry, got prompts=%d cached=%d", prompts.Load(), eng.CachedCount())
	}

	// Security invariant: Forwarded agent request MUST bypass TTL cache!
	fwdCtx := ttlCtx
	fwdCtx.IsForwarded = true
	evFwd, err := eng.Evaluate(ctx, fwdCtx)
	if err != nil || evFwd.Decision != audit.DecisionApproved {
		t.Fatalf("forwarded eval expected fresh interactive prompt, got %+v %v", evFwd, err)
	}
	if prompts.Load() != 2 {
		t.Fatalf("expected forwarded request to trigger prompt (count=2), got %d", prompts.Load())
	}

	// Security invariant: LockAll immediately invalidates cache.
	eng.LockAll()
	if eng.CachedCount() != 0 {
		t.Fatalf("expected 0 cached entries after LockAll")
	}
	ev3, err := eng.Evaluate(ctx, ttlCtx)
	if err != nil || ev3.Decision != audit.DecisionApproved {
		t.Fatalf("post-lock eval expected fresh approval, got %+v %v", ev3, err)
	}
	if prompts.Load() != 3 {
		t.Fatalf("expected 3 prompts after lock, got %d", prompts.Load())
	}

	// TTL expiration forces re-prompt.
	now = now.Add(61 * time.Second)
	ev4, err := eng.Evaluate(ctx, ttlCtx)
	if err != nil || ev4.Decision != audit.DecisionApproved {
		t.Fatalf("expired ttl eval expected fresh approval, got %+v %v", ev4, err)
	}
	if prompts.Load() != 4 {
		t.Fatalf("expected 4 prompts after ttl expiry, got %d", prompts.Load())
	}

	// 3. Notify-only skips interactive prompt for local use, but STILL prompts if forwarded.
	prompts.Store(0)
	notifyCtx := auth.SignContext{
		Key: config.KeyMetadata{
			ID:     "k-notify",
			Policy: config.ApprovalPolicy{Mode: config.ApprovalNotifyOnly},
		},
	}
	evN, err := eng.Evaluate(ctx, notifyCtx)
	if err != nil || evN.Decision != audit.DecisionNotify || prompts.Load() != 0 {
		t.Fatalf("notify-only local failed: %+v err=%v prompts=%d", evN, err, prompts.Load())
	}
	notifyCtx.IsForwarded = true
	evNFwd, err := eng.Evaluate(ctx, notifyCtx)
	if err != nil || evNFwd.Decision != audit.DecisionApproved || prompts.Load() != 1 {
		t.Fatalf("notify-only forwarded must prompt: %+v err=%v prompts=%d", evNFwd, err, prompts.Load())
	}

	// 4. Nothing skips interactive prompt and notification for local use, but STILL prompts if forwarded.
	prompts.Store(0)
	nothingCtx := auth.SignContext{
		Key: config.KeyMetadata{
			ID:     "k-nothing",
			Policy: config.ApprovalPolicy{Mode: config.ApprovalNothing},
		},
	}
	evNothing, err := eng.Evaluate(ctx, nothingCtx)
	if err != nil || !evNothing.Allowed || evNothing.Decision != audit.DecisionNothing || prompts.Load() != 0 {
		t.Fatalf("nothing local failed: %+v err=%v prompts=%d", evNothing, err, prompts.Load())
	}
	nothingCtx.IsForwarded = true
	evNothingFwd, err := eng.Evaluate(ctx, nothingCtx)
	if err != nil || evNothingFwd.Decision != audit.DecisionApproved || prompts.Load() != 1 {
		t.Fatalf("nothing forwarded must prompt: %+v err=%v prompts=%d", evNothingFwd, err, prompts.Load())
	}

	// 5. Denial maps cleanly to DecisionDenied.
	shouldApprove = false
	evDeny, err := eng.Evaluate(ctx, alwaysCtx)
	if !errors.Is(err, auth.ErrDenied) || evDeny == nil || evDeny.Allowed || evDeny.Decision != audit.DecisionDenied {
		t.Fatalf("expected ErrDenied + DecisionDenied, got ev=%+v err=%v", evDeny, err)
	}
}
