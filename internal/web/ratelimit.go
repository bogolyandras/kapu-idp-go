package web

import (
	"sync"
	"time"
)

// limiter counts failures per key in a fixed window. It is in-memory, so
// limits reset on restart and are per instance.
type limiter struct {
	mu      sync.Mutex
	entries map[string]*failEntry
	now     func() time.Time
}

type failEntry struct {
	count int
	start time.Time
}

const maxLimiterEntries = 100_000

func newLimiter() *limiter {
	return &limiter{entries: map[string]*failEntry{}, now: time.Now}
}

// blocked reports whether key has reached limit failures in the current window.
func (l *limiter) blocked(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	return e != nil && l.now().Sub(e.start) < failWindow && e.count >= limit
}

// fail records one failure for key.
func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= maxLimiterEntries {
		for k, e := range l.entries {
			if now.Sub(e.start) >= failWindow {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxLimiterEntries { // still full: shed everything rather than grow
			l.entries = map[string]*failEntry{}
		}
	}
	e := l.entries[key]
	if e == nil || now.Sub(e.start) >= failWindow {
		l.entries[key] = &failEntry{count: 1, start: now}
		return
	}
	e.count++
}
