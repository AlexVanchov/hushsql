package authn

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxSources bounds the limiter's memory.
const maxSources = 65536

// Limiter counts failed logins per source address and locks a source out
// for a while once it has too many.
type Limiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
	src     map[string]*source
}

type source struct {
	fails  int
	first  time.Time
	locked time.Time // end of the lockout
}

// NewLimiter locks a source for lockout after max failures within window.
// max <= 0 turns it off.
func NewLimiter(max int, window, lockout time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{max: max, window: window, lockout: lockout, now: now, src: map[string]*source{}}
}

// SourceKey is the limiter key of a remote address: the IPv4 address or the
// IPv6 /64, since one host owns a whole /64; a zone (fe80::1%eth0) stays part of the key.
func SourceKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	zone := ip.Zone()
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		return ip.String()
	}
	key := netip.PrefixFrom(ip, 64).Masked().Addr().String()
	if zone != "" {
		key += "%" + zone
	}
	return key
}

// Blocked reports whether key is locked out now.
func (l *Limiter) Blocked(key string) bool {
	if l == nil || l.max <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.src[key]
	return s != nil && l.now().Before(s.locked)
}

// Fail records a failed login and reports whether key is now locked out.
func (l *Limiter) Fail(key string) bool {
	if l == nil || l.max <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s := l.src[key]
	if s == nil {
		if len(l.src) >= maxSources {
			l.evict(now)
		}
		s = &source{first: now}
		l.src[key] = s
	}
	if now.Sub(s.first) > l.window && !now.Before(s.locked) {
		s.fails, s.first = 0, now
	}
	s.fails++
	if s.fails >= l.max {
		s.locked = now.Add(l.lockout)
		s.fails, s.first = 0, now
		return true
	}
	return false
}

// evict drops expired sources, then arbitrary ones: memory stays bounded
// even when failures arrive from more addresses than the table holds.
func (l *Limiter) evict(now time.Time) {
	for k, s := range l.src {
		if now.Sub(s.first) > l.window && !now.Before(s.locked) {
			delete(l.src, k)
		}
	}
	// Free a sixteenth at once, so a flood does not sweep on every failure.
	for k := range l.src {
		if len(l.src) <= maxSources-maxSources/16 {
			break
		}
		delete(l.src, k)
	}
}

// Len is the number of tracked sources.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.src)
}
