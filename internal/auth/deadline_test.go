package auth

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
)

func waitSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func multiBranchToken(t *testing.T, f *fixture) []byte {
	t.Helper()
	// Branch 1 does not match 192.168.56.110:80; branch 2 does.
	sc := labpolicy.ScopeV2(testAudience, f.now.Add(30*time.Minute), []string{"10.0.0.0/24"}, []int{22}, nil)
	sc.Grants = append(sc.Grants, labpolicy.Grants([]string{"192.168.56.0/24"}, []int{80}, nil)...)
	tok, err := Issue(f.priv, testAudience, sc, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAuthorizationTimeoutBeforeLaterMatchingBranch(t *testing.T) {
	f := newFixture(t)
	tok := multiBranchToken(t, f)
	req := scan("192.168.56.110", f.now, 80)

	// Baseline: without slowness, the later branch authorizes the request.
	if _, err := f.v.Authorize(tok, req); err != nil {
		t.Fatalf("normal multi-branch call should be allowed: %v", err)
	}

	entered := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	release := make(chan struct{})
	var started atomic.Bool
	orig := authorizeEvaluator
	authorizeEvaluator = func(a biscuit.Authorizer) error {
		started.Store(true)
		entered <- struct{}{}
		defer func() { finished <- struct{}{} }()
		<-release
		return a.Authorize()
	}
	t.Cleanup(func() {
		close(release)
		if started.Load() {
			<-finished
		}
		authorizeEvaluator = orig
	})

	v := f.v.CloneWithDeadlineForTest(80*time.Millisecond, 4, nil)
	_, recheck, err := v.AuthorizeForDispatch(tok, req)
	waitSignal(t, entered, "evaluator entry")
	if recheck != nil {
		t.Fatal("timed-out authorization must not return a dispatch recheck")
	}
	if !errors.Is(err, ErrAuthTimeout) || KindOf(err) != KindTimeout {
		t.Fatalf("want ErrAuthTimeout (KindTimeout), got %v (kind=%d)", err, KindOf(err))
	}
	if got := DenialReason(err); got != "authorization timeout" {
		t.Fatalf("DenialReason = %q, want %q", got, "authorization timeout")
	}
}

func TestAuthorizationTimeoutWithMissingFinalAtom(t *testing.T) {
	f := newFixture(t)
	sc := labpolicy.ScopeV2(testAudience, f.now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{80}, nil)
	sc.ContextID = "ctx-required"
	tok, err := Issue(f.priv, testAudience, sc, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}

	// Missing final context atom (ContextID is empty) and unsatisfied port atom.
	cases := []struct {
		name string
		req  policy.Request
	}{
		{"missing context atom", scan("192.168.56.110", f.now, 80)},
		{"unsatisfied port atom", func() policy.Request {
			r := scan("192.168.56.110", f.now, 22)
			r.ContextID = "ctx-required"
			return r
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.v.Authorize(tok, tc.req); KindOf(err) != KindScope {
				t.Fatalf("baseline without timeout: want KindScope, got %v", err)
			}

			entered := make(chan struct{}, 1)
			finished := make(chan struct{}, 1)
			release := make(chan struct{})
			var started atomic.Bool
			v := f.v.CloneWithDeadlineForTest(80*time.Millisecond, 2, func(a biscuit.Authorizer) error {
				started.Store(true)
				entered <- struct{}{}
				defer func() { finished <- struct{}{} }()
				<-release
				return a.Authorize()
			})
			t.Cleanup(func() {
				close(release)
				if started.Load() {
					<-finished
				}
			})

			_, err := v.Authorize(tok, tc.req)
			waitSignal(t, entered, "evaluator entry")
			if !errors.Is(err, ErrAuthTimeout) || KindOf(err) != KindTimeout || DenialReason(err) != "authorization timeout" {
				t.Fatalf("want authorization timeout, got %v (kind=%d, reason=%q)", err, KindOf(err), DenialReason(err))
			}
		})
	}
}

func TestAuthorizationTimeoutCoversParsing(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)

	entered := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	release := make(chan struct{})
	var started atomic.Bool
	orig := unmarshalToken
	unmarshalToken = func(raw []byte) (*biscuit.Biscuit, error) {
		started.Store(true)
		entered <- struct{}{}
		defer func() { finished <- struct{}{} }()
		<-release
		return orig(raw)
	}
	t.Cleanup(func() {
		close(release)
		if started.Load() {
			<-finished
		}
		unmarshalToken = orig
	})

	v := f.v.CloneWithDeadlineForTest(80*time.Millisecond, 2, nil)
	_, err := v.Authorize(f.root, req)
	waitSignal(t, entered, "parse hook entry")
	if !errors.Is(err, ErrAuthTimeout) || DenialReason(err) != "authorization timeout" {
		t.Fatalf("want authorization timeout during parsing, got %v", err)
	}
}

func TestAuthorizationTimeoutAtDispatchRecheck(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)

	var slow, started atomic.Bool
	entered := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	release := make(chan struct{})
	v := f.v.CloneWithDeadlineForTest(120*time.Millisecond, 2, func(a biscuit.Authorizer) error {
		if slow.Load() {
			started.Store(true)
			entered <- struct{}{}
			defer func() { finished <- struct{}{} }()
			<-release
		}
		return a.Authorize()
	})
	t.Cleanup(func() {
		close(release)
		if started.Load() {
			<-finished
		}
	})

	_, recheck, err := v.AuthorizeForDispatch(f.root, req)
	if err != nil {
		t.Fatalf("initial authorize should succeed: %v", err)
	}

	slow.Store(true)
	err = recheck(f.now, req.Contract)
	waitSignal(t, entered, "recheck evaluator entry")
	if !errors.Is(err, ErrAuthTimeout) || KindOf(err) != KindTimeout || DenialReason(err) != "authorization timeout" {
		t.Fatalf("dispatch recheck want authorization timeout, got %v", err)
	}
}

func TestAuthorizationSemaphoreFullFailsClosed(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)

	const slots = 2
	var block atomic.Bool
	block.Store(true)
	var calls, blocked atomic.Int32
	entered := make(chan struct{}, slots+2)
	finished := make(chan struct{}, slots+2)
	release := make(chan struct{})

	v := f.v.CloneWithDeadlineForTest(80*time.Millisecond, slots, func(a biscuit.Authorizer) error {
		calls.Add(1)
		if block.Load() {
			blocked.Add(1)
			entered <- struct{}{}
			defer func() { finished <- struct{}{} }()
			<-release
		}
		return a.Authorize()
	})
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
			for i := int32(0); i < blocked.Load(); i++ {
				<-finished
			}
		}
	})

	// Saturate all semaphore slots with timed-out evaluations.
	for i := 0; i < slots; i++ {
		_, err := v.Authorize(f.root, req)
		waitSignal(t, entered, "semaphore slot entry")
		if !errors.Is(err, ErrAuthTimeout) {
			t.Fatalf("call %d: want ErrAuthTimeout, got %v", i, err)
		}
	}

	// Next call must fail closed within the deadline without blocking forever
	// or spawning an additional evaluation goroutine.
	start := time.Now()
	_, err := v.Authorize(f.root, req)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrAuthTimeout) || DenialReason(err) != "authorization timeout" {
		t.Fatalf("semaphore-full call: want authorization timeout, got %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("semaphore-full call blocked too long: %v", elapsed)
	}
	if got := calls.Load(); got != slots {
		t.Fatalf("evaluator invoked %d times while semaphore held %d slots; want %d", got, slots, slots)
	}

	// Once wedged evaluations drain, normal calls succeed again.
	block.Store(false)
	close(release)
	released = true
	for i := 0; i < slots; i++ {
		<-finished
	}

	if _, err := v.Authorize(f.root, req); err != nil {
		t.Fatalf("normal call after semaphore drain should succeed: %v", err)
	}
}

func TestAuthorizationPanicCaughtAndReleasesSemaphore(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)

	var shouldPanic atomic.Bool
	shouldPanic.Store(true)
	v := f.v.CloneWithDeadlineForTest(200*time.Millisecond, 1, func(a biscuit.Authorizer) error {
		if shouldPanic.Load() {
			panic("injected evaluator panic")
		}
		return a.Authorize()
	})

	// Repeated panics must all deny and release the single semaphore slot.
	for i := 0; i < 3; i++ {
		if _, err := v.Authorize(f.root, req); KindOf(err) != KindInvalid {
			t.Fatalf("panic attempt %d: want KindInvalid, got %v", i, err)
		}
	}

	shouldPanic.Store(false)
	_, recheck, err := v.AuthorizeForDispatch(f.root, req)
	if err != nil {
		t.Fatalf("normal call after panics should succeed: %v", err)
	}

	// Panic during dispatch recheck is also caught and denied.
	shouldPanic.Store(true)
	if err := recheck(f.now, req.Contract); KindOf(err) != KindInvalid {
		t.Fatalf("recheck panic: want KindInvalid, got %v", err)
	}
	shouldPanic.Store(false)
	if err := recheck(f.now, req.Contract); err != nil {
		t.Fatalf("recheck after panic should succeed: %v", err)
	}
}

func TestWorldRunTimeoutMapsToErrAuthTimeout(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)

	var calls atomic.Int32
	v := f.v.CloneWithDeadlineForTest(200*time.Millisecond, 2, func(biscuit.Authorizer) error {
		calls.Add(1)
		return datalog.ErrWorldRunLimitTimeout
	})
	_, err := v.Authorize(f.root, req)
	if !errors.Is(err, ErrAuthTimeout) || KindOf(err) != KindTimeout || DenialReason(err) != "authorization timeout" {
		t.Fatalf("want ErrAuthTimeout, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("world run timeout should not retry expiry diagnosis; calls=%d", calls.Load())
	}
}
