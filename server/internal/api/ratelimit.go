package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxLimiterEntries = 4096

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

type RateLimiter struct {
	mu           sync.Mutex
	ratePerSec   float64
	burst        float64
	buckets      map[string]*tokenBucket
	lastCleanup  time.Time
	nowFunc      func() time.Time
}

func NewRateLimiter(requestsPerMinute float64, burst int) *RateLimiter {
	return &RateLimiter{
		ratePerSec:  requestsPerMinute / 60.0,
		burst:       float64(burst),
		buckets:     make(map[string]*tokenBucket),
		lastCleanup: time.Now(),
		nowFunc:     time.Now,
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	if rl == nil || rl.ratePerSec <= 0 || rl.burst <= 0 {
		return true
	}

	now := rl.nowFunc()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastCleanup) > 5*time.Minute || len(rl.buckets) >= maxLimiterEntries {
		cutoff := now.Add(-10 * time.Minute)
		for k, b := range rl.buckets {
			if b.lastSeen.Before(cutoff) {
				delete(rl.buckets, k)
			}
		}
		// Hard cap protects small VPS RAM against randomized IP floods.
		if len(rl.buckets) >= maxLimiterEntries {
			clear(rl.buckets)
		}
		rl.lastCleanup = now
	}

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{
			tokens:   rl.burst - 1.0,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rl.ratePerSec
		if b.tokens > rl.burst {
			b.tokens = rl.burst
		}
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func clientIP(r *http.Request, trustProxy bool) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP := net.ParseIP(host)

	if trustProxy && remoteIP != nil && (remoteIP.IsLoopback() || remoteIP.IsPrivate()) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if candidate := strings.TrimSpace(parts[0]); candidate != "" {
				if parsed := net.ParseIP(candidate); parsed != nil {
					return parsed.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
	}

	if remoteIP != nil {
		return remoteIP.String()
	}
	return host
}
