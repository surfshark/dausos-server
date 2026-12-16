// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"sync"
	"testing"
)

func TestPortManagerConstruct(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		from, to int
		ok       bool
	}{
		{"range", 7000, 7009, true},
		{"single port", 7000, 7000, true},
		{"whole range", 1, 65535, true},
		{"from zero", 0, 10, false},
		{"negative", -5, 10, false},
		{"past 65535", 65000, 65536, false},
		{"reversed", 7009, 7000, false},
	} {
		err := (&PortManager{PortFrom: tc.from, PortTo: tc.to}).Construct()
		if (err == nil) != tc.ok {
			t.Errorf("%s: Construct(%d-%d) error = %v, want ok = %v", tc.name, tc.from, tc.to, err, tc.ok)
		}
	}
}

func TestPortManagerReservesEachPortOnce(t *testing.T) {
	t.Parallel()

	p := &PortManager{PortFrom: testPortFrom, PortTo: testPortTo}
	if err := p.Construct(); err != nil {
		t.Fatalf("Construct: %v", err)
	}

	seenPorts := make(map[uint32]bool)

	var reserved [][]uint32

	// 10 ports, 3 at a time: three reservations fit.
	for range 3 {
		ports, err := p.GetNext(3)
		if err != nil {
			t.Fatalf("GetNext: %v", err)
		}

		if len(ports) != 3 {
			t.Fatalf("got %d ports, want 3", len(ports))
		}

		for _, port := range ports {
			if port < testPortFrom || port > testPortTo {
				t.Fatalf("port %d is outside %d-%d", port, testPortFrom, testPortTo)
			}

			if seenPorts[port] {
				t.Fatalf("port %d was handed out twice", port)
			}

			seenPorts[port] = true
		}

		reserved = append(reserved, ports)
	}

	// One port is left. A request for more fails and must not take it.
	if _, err := p.GetNext(2); err == nil {
		t.Fatal("GetNext reserved more ports than are free")
	}

	last, err := p.GetNext(1)
	if err != nil {
		t.Fatalf("the failed request consumed the last port: %v", err)
	}

	if seenPorts[last[0]] {
		t.Fatalf("port %d was handed out twice", last[0])
	}

	if _, err = p.GetNext(1); err == nil {
		t.Fatal("GetNext succeeded with every port taken")
	}

	// Freed ports come back, and only those.
	p.Free(reserved[0])

	again, err := p.GetNext(3)
	if err != nil {
		t.Fatalf("GetNext after Free: %v", err)
	}

	for _, port := range again {
		found := false

		for _, freed := range reserved[0] {
			found = found || freed == port
		}

		if !found {
			t.Fatalf("port %d was not among the freed ports %v", port, reserved[0])
		}
	}
}

func TestPortManagerConcurrent(t *testing.T) {
	t.Parallel()

	p := &PortManager{PortFrom: 20000, PortTo: 20199}
	if err := p.Construct(); err != nil {
		t.Fatalf("Construct: %v", err)
	}

	var (
		wg   sync.WaitGroup
		mux  sync.Mutex
		seen = make(map[uint32]int)
	)

	for range 100 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			ports, err := p.GetNext(2)
			if err != nil {
				t.Errorf("GetNext: %v", err)

				return
			}

			mux.Lock()
			defer mux.Unlock()

			for _, port := range ports {
				seen[port]++
			}
		}()
	}

	wg.Wait()

	if len(seen) != 200 {
		t.Fatalf("%d distinct ports reserved, want 200", len(seen))
	}

	for port, n := range seen {
		if n != 1 {
			t.Fatalf("port %d was handed out %d times", port, n)
		}
	}
}
