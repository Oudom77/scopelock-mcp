package firewall

import (
	"fmt"
	"testing"
	"time"
)

func TestDenialLimiterCooldownAndBoundedMemory(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	lim := NewDenialLimiter(3, 10*time.Second, 20*time.Second, 4, clock)

	if !lim.Allow("caller-a") {
		t.Fatal("fresh caller blocked")
	}
	lim.RecordInvalid("caller-a")
	lim.RecordInvalid("caller-a")
	if !lim.Allow("caller-a") {
		t.Fatal("caller blocked before reaching MaxInvalid")
	}
	lim.RecordInvalid("caller-a")
	if lim.Allow("caller-a") {
		t.Fatal("caller must be rate-limited after MaxInvalid failures")
	}
	// Another caller is unaffected.
	if !lim.Allow("caller-b") {
		t.Fatal("unrelated caller affected by caller-a cooldown")
	}
	// After cooldown elapses, caller-a recovers.
	now = now.Add(21 * time.Second)
	if !lim.Allow("caller-a") {
		t.Fatal("caller did not recover after cooldown")
	}

	// Bounded memory: inserting 100 distinct keys must never exceed MaxKeys=4.
	for i := 0; i < 100; i++ {
		lim.RecordInvalid(fmt.Sprintf("spammer-%d", i))
		if lim.Size() > 4 {
			t.Fatalf("limiter grew past MaxKeys=4: size=%d", lim.Size())
		}
	}
}
