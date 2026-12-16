// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package utils

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// RateLimiter limits how many events each source may make: burst back to
// back, then perMinute sustained.
type RateLimiter struct {
	perSecond rate.Limit
	burst     int

	mux     sync.Mutex
	sources map[netip.Prefix]*rate.Limiter
	swept   time.Time
}

func NewRateLimiter(perMinute, burst int) (*RateLimiter, error) {
	if perMinute < 1 || burst < 1 {
		return nil, errors.New("per minute and burst must be at least 1")
	}

	return &RateLimiter{
		perSecond: rate.Limit(float64(perMinute) / 60),
		burst:     burst,
		sources:   make(map[netip.Prefix]*rate.Limiter),
		swept:     time.Now(),
	}, nil
}

// Allow counts one event from remoteAddr, a "host:port" remote address,
// against the source that address belongs to, and reports whether it is within
// the limit. A refused event costs the source nothing.
func (l *RateLimiter) Allow(remoteAddr string, now time.Time) bool {
	source := l.sourceOf(remoteAddr)

	l.mux.Lock()
	defer l.mux.Unlock()

	l.sweep(now)

	limiter := l.sources[source]
	if limiter == nil {
		limiter = rate.NewLimiter(l.perSecond, l.burst)
		l.sources[source] = limiter
	}

	return limiter.AllowN(now, 1)
}

// sweep forgets, once a minute, the sources whose bucket is full again: a
// source that is forgotten starts with a full bucket, so nothing is given
// away. The caller holds l.mux.
func (l *RateLimiter) sweep(now time.Time) {
	if now.Sub(l.swept) < time.Minute {
		return
	}

	l.swept = now

	for source, limiter := range l.sources {
		if limiter.TokensAt(now) >= float64(l.burst) {
			delete(l.sources, source)
		}
	}
}

// sourceOf returns the source a "host:port" remote address belongs to: the
// address itself for IPv4, its /64 for IPv6, where one client normally has a
// whole /64 to pick addresses from. Addresses that cannot be parsed share one
// source.
func (l *RateLimiter) sourceOf(remoteAddr string) netip.Prefix {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return netip.Prefix{}
	}

	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}

	return netip.PrefixFrom(ip, 64).Masked()
}
