// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package utils

import (
	"net/netip"
	"testing"
	"time"
)

func TestRateLimiter(t *testing.T) {
	t.Parallel()

	// A burst of three, then one event per second.
	l, err := NewRateLimiter(60, 3)
	if err != nil {
		t.Fatalf("NewRateLimiter: %v", err)
	}

	// The same address from different ports is one source.
	source, otherPort := "192.0.2.1:40000", "192.0.2.1:40001"
	other := "192.0.2.2:40000"
	now := time.Now()

	if !l.Allow(otherPort, now) {
		t.Fatal("first event refused")
	}

	for i := range 2 {
		if !l.Allow(source, now) {
			t.Fatalf("event %d of the burst refused", i+2)
		}
	}

	if l.Allow(source, now) {
		t.Fatal("fourth event allowed with the burst spent")
	}

	if !l.Allow(other, now) {
		t.Fatal("another source was refused")
	}

	if l.Allow(source, now.Add(500*time.Millisecond)) {
		t.Fatal("allowed half a second later, before an event was earned back")
	}

	if !l.Allow(source, now.Add(1100*time.Millisecond)) {
		t.Fatal("refused after an event was earned back")
	}

	if l.Allow(source, now.Add(1200*time.Millisecond)) {
		t.Fatal("a second event allowed for the one earned back")
	}
}

func TestRateLimiterSweep(t *testing.T) {
	t.Parallel()

	// A burst of ten that takes ten minutes to earn back.
	l, err := NewRateLimiter(1, 10)
	if err != nil {
		t.Fatalf("NewRateLimiter: %v", err)
	}

	spent, other := "192.0.2.1:40000", "192.0.2.2:40000"
	now := time.Now()

	for range 10 {
		l.Allow(spent, now)
	}

	// Three minutes on, the sweep runs. The spent source must be remembered,
	// or it would get a new burst of ten instead of the three it earned back.
	now = now.Add(3 * time.Minute)
	l.Allow(other, now)

	if _, ok := l.sources[l.sourceOf(spent)]; !ok {
		t.Fatal("a source with a spent burst was forgotten early")
	}

	allowed := 0
	for l.Allow(spent, now) {
		allowed++
	}

	if allowed != 3 {
		t.Fatalf("%d events allowed after three minutes, want 3", allowed)
	}

	// Once the buckets are full again the sources are forgotten.
	now = now.Add(11 * time.Minute)
	l.Allow("192.0.2.3:40000", now)

	if len(l.sources) != 1 {
		t.Fatalf("%d sources remembered, want only the one just seen", len(l.sources))
	}
}

func TestSourceOf(t *testing.T) {
	t.Parallel()

	l, err := NewRateLimiter(60, 10)
	if err != nil {
		t.Fatalf("NewRateLimiter: %v", err)
	}

	for remoteAddr, want := range map[string]string{
		"203.0.113.7:5000":            "203.0.113.7/32",
		"203.0.113.7:6000":            "203.0.113.7/32",
		"[::ffff:203.0.113.7]:5000":   "203.0.113.7/32",
		"[2001:db8:1:2:aaaa::1]:5000": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:6000": "2001:db8:1:2::/64",
		"[2001:db8:1:3::9]:6000":      "2001:db8:1:3::/64",
		"[fe80::1%eth0]:6000":         "fe80::/64",
	} {
		if got := l.sourceOf(remoteAddr).String(); got != want {
			t.Errorf("%s: source %s, want %s", remoteAddr, got, want)
		}
	}

	for _, remoteAddr := range []string{"", "203.0.113.7", "not an address:1"} {
		if got := l.sourceOf(remoteAddr); got != (netip.Prefix{}) {
			t.Errorf("%q: source %s, want the shared zero source", remoteAddr, got)
		}
	}
}
