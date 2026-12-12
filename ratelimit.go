package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rateLimiter is a small per-client token bucket. The DoH endpoint is unauthenticated by
// design (the identity in the path is a soft gate), so without a limit a single client can
// make the server fan out unlimited upstream queries.
type rateLimiter struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	burst    float64
	buckets  map[string]*bucket
	maxKeys  int
	lastSwep time.Time
	now      func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rps float64, burst int) *rateLimiter {
	return &rateLimiter{rate: rps, burst: float64(burst), buckets: map[string]*bucket{}, maxKeys: 100000, now: time.Now}
}

// allow reports whether key may proceed; when it may not, retryAfter is the wait in seconds.
func (l *rateLimiter) allow(key string) (bool, int) {
	if l == nil || l.rate <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastSwep) > time.Minute || len(l.buckets) > l.maxKeys {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 2*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastSwep = now
		if len(l.buckets) > l.maxKeys { // still full of live keys: shed rather than grow
			return false, 1
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		wait := int((1-b.tokens)/l.rate) + 1
		return false, wait
	}
	b.tokens--
	return true, 0
}

// clientKey identifies the caller. Forwarded headers are only believed when the operator
// says the server sits behind a trusted reverse proxy (TRUST_PROXY=true); otherwise a client
// could mint a fresh bucket per request by spoofing X-Forwarded-For.
func clientKey(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			parts := strings.Split(xf, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	// Group IPv6 clients by /64 so one host cannot rotate through its whole prefix.
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return host
}

func (s *Server) limited(w http.ResponseWriter, r *http.Request) bool {
	ok, wait := s.limiter.allow(clientKey(r, s.config.TrustProxy))
	if ok {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(wait))
	http.Error(w, "Too many requests", http.StatusTooManyRequests)
	return true
}
