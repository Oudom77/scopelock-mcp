package firewall

import (
	"sync"
	"time"
)

// DenialLimiter enforces bounded rate limiting on repeated invalid or
// unauthorized requests (such as a confused/adversarial LLM spamming forged
// credentials). Memory is strictly capped at MaxKeys entries, and the limiter
// can ONLY deny requests — it never grants or bypasses authorization.
type DenialLimiter struct {
	MaxInvalid int
	Window     time.Duration
	Cooldown   time.Duration
	MaxKeys    int
	Now        func() time.Time

	mu      sync.Mutex
	buckets map[string]*denialBucket
}

type denialBucket struct {
	count        int
	windowStart  time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

// NewDenialLimiter returns a bounded limiter with safe defaults.
func NewDenialLimiter(maxInvalid int, window, cooldown time.Duration, maxKeys int, now func() time.Time) *DenialLimiter {
	if maxInvalid <= 0 {
		maxInvalid = 20
	}
	if window <= 0 {
		window = 10 * time.Second
	}
	if cooldown <= 0 {
		cooldown = 15 * time.Second
	}
	if maxKeys <= 0 {
		maxKeys = 1024
	}
	if now == nil {
		now = time.Now
	}
	return &DenialLimiter{
		MaxInvalid: maxInvalid,
		Window:     window,
		Cooldown:   cooldown,
		MaxKeys:    maxKeys,
		Now:        now,
		buckets:    map[string]*denialBucket{},
	}
}

// Allow reports whether callerKey is currently permitted to attempt an
// authorization check. Returns false while the key is in cooldown.
func (l *DenialLimiter) Allow(callerKey string) bool {
	if l == nil {
		return true
	}
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[callerKey]
	if !ok {
		return true
	}
	b.lastSeen = now
	if now.Before(b.blockedUntil) {
		return false
	}
	if now.Sub(b.windowStart) >= l.Window {
		delete(l.buckets, callerKey)
	}
	return true
}

// RecordInvalid records an invalid/forged attempt for callerKey, triggering a
// cooldown once MaxInvalid failures occur within Window.
func (l *DenialLimiter) RecordInvalid(callerKey string) {
	if l == nil {
		return
	}
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[callerKey]
	if !ok {
		if len(l.buckets) >= l.MaxKeys {
			l.evictOneLocked(now)
		}
		b = &denialBucket{windowStart: now, lastSeen: now}
		l.buckets[callerKey] = b
	}
	b.lastSeen = now
	if now.Sub(b.windowStart) >= l.Window {
		b.count = 0
		b.windowStart = now
	}
	b.count++
	if b.count >= l.MaxInvalid {
		b.blockedUntil = now.Add(l.Cooldown)
	}
}

// Size returns the current number of tracked keys (for tests).
func (l *DenialLimiter) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *DenialLimiter) evictOneLocked(now time.Time) {
	// Prefer evicting an already-expired bucket; otherwise evict the least recently seen.
	var oldestKey string
	var oldestTime time.Time
	for k, b := range l.buckets {
		if !now.Before(b.blockedUntil) && now.Sub(b.windowStart) >= l.Window {
			delete(l.buckets, k)
			return
		}
		if oldestKey == "" || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
		}
	}
	if oldestKey != "" {
		delete(l.buckets, oldestKey)
	}
}
