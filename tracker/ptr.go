package tracker

import (
	"context"
	"net"
	"sync"
	"time"
)

// PTRResolver resolves an IP address to a reverse-DNS (PTR) server hostname.
// PTR hostnames represent server infrastructure names, NOT authoritative client
// domains, and are kept strictly separate from the domain ranking.
type PTRResolver interface {
	LookupHost(ctx context.Context, ip string) (string, error)
}

type ptrCacheEntry struct {
	host      string
	expiresAt time.Time
}

// CachingPTRResolver wraps a reverse-DNS lookup function with a bounded,
// TTL-expiring in-memory cache and per-lookup timeout.
type CachingPTRResolver struct {
	lookupAddr  func(ctx context.Context, addr string) ([]string, error)
	timeout     time.Duration
	positiveTTL time.Duration
	negativeTTL time.Duration
	maxEntries  int
	now         func() time.Time

	mu    sync.Mutex
	cache map[string]ptrCacheEntry
}

// NewCachingPTRResolver returns a PTR resolver backed by net.DefaultResolver.
func NewCachingPTRResolver() *CachingPTRResolver {
	return &CachingPTRResolver{
		lookupAddr:  net.DefaultResolver.LookupAddr,
		timeout:     2 * time.Second,
		positiveTTL: 30 * time.Minute,
		negativeTTL: 10 * time.Minute,
		maxEntries:  512,
		now:         time.Now,
		cache:       make(map[string]ptrCacheEntry),
	}
}

func (r *CachingPTRResolver) LookupHost(ctx context.Context, ip string) (string, error) {
	key := canonicalIP(ip)
	if key == "" {
		return "", nil
	}
	now := r.now()

	r.mu.Lock()
	if entry, ok := r.cache[key]; ok && now.Before(entry.expiresAt) {
		r.mu.Unlock()
		return entry.host, nil
	}
	r.mu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	names, err := r.lookupAddr(lookupCtx, key)
	host := ""
	if err == nil {
		for _, n := range names {
			if norm := NormalizeDomain(n); norm != "" {
				host = norm
				break
			}
		}
	}

	ttl := r.negativeTTL
	if host != "" {
		ttl = r.positiveTTL
	}

	r.mu.Lock()
	if len(r.cache) >= r.maxEntries {
		// Evict expired entries first, then clear if still full.
		for k, v := range r.cache {
			if !now.Before(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= r.maxEntries {
			clear(r.cache)
		}
	}
	r.cache[key] = ptrCacheEntry{
		host:      host,
		expiresAt: now.Add(ttl),
	}
	r.mu.Unlock()

	return host, err
}
