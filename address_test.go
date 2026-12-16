// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import "testing"

func newTestAddressManager(t *testing.T, subnet string) (*AddressManager, error) {
	t.Helper()

	a := &AddressManager{Subnet: subnet}

	return a, a.Construct()
}

func TestAddressManagerConstruct(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		subnet string
		count  uint32 // 0 means an error
	}{
		{"10.8.0.0/16", 32767},
		{"10.8.0.0/28", 7},
		{"10.8.0.0/30", 1},
		{"10.8.0.0/31", 0},
		{"10.8.0.0/32", 0},
		{"fd00::/64", 0},
		{"10.8.0.0", 0},
		{"", 0},
	} {
		a, err := newTestAddressManager(t, tc.subnet)
		if (err == nil) != (tc.count > 0) || (err == nil && a.count != tc.count) {
			t.Errorf("%q: count %d, err %v; want count %d", tc.subnet, a.count, err, tc.count)
		}
	}
}

// A freed ident comes back only after the rest of the subnet has been
// handed out, and never while it is taken.
func TestAddressManagerRotates(t *testing.T) {
	t.Parallel()

	a, err := newTestAddressManager(t, "10.8.0.0/28")
	if err != nil {
		t.Fatalf("Construct: %v", err)
	}

	first, err := a.GetNext()
	if err != nil {
		t.Fatalf("GetNext: %v", err)
	}

	kept, err := a.GetNext()
	if err != nil {
		t.Fatalf("GetNext: %v", err)
	}

	a.Free(first)

	// 5 idents are left that were never handed out. They come first.
	for i := range 5 {
		ident, err := a.GetNext()
		if err != nil {
			t.Fatalf("GetNext %d: %v", i, err)
		}

		if ident == first || ident == kept || ident < 1 || ident > 7 {
			t.Fatalf("GetNext %d returned %d; freed %d, taken %d", i, ident, first, kept)
		}

		a.Free(ident)
	}

	// Round again: the freed one is next, the taken one is skipped.
	if ident, err := a.GetNext(); err != nil || ident != first {
		t.Fatalf("GetNext returned %d, %v; want the first ident %d", ident, err, first)
	}

	if ident, err := a.GetNext(); err != nil || ident == kept || ident == first {
		t.Fatalf("GetNext returned %d, %v; %d and %d are taken", ident, err, kept, first)
	}
}

func TestAddressManagerExhausted(t *testing.T) {
	t.Parallel()

	a, err := newTestAddressManager(t, "10.8.0.0/28")
	if err != nil {
		t.Fatalf("Construct: %v", err)
	}

	seen := make(map[uint32]bool)
	addresses := make(map[string]bool)

	// A /28 holds idents 1 to 7, each with a /31 of its own. Ident 0 is
	// never handed out.
	for range 7 {
		ident, err := a.GetNext()
		if err != nil || ident == 0 || seen[ident] {
			t.Fatalf("GetNext returned %d, %v", ident, err)
		}

		seen[ident] = true

		session := &Session{ident: ident}
		if err = session.SetAddresses(a.subnet); err != nil || addresses[session.address] {
			t.Fatalf("ident %d got address %q, %v", ident, session.address, err)
		}

		addresses[session.address] = true
	}

	// Freeing ident 0 frees nothing.
	a.Free(0)

	if ident, err := a.GetNext(); err == nil {
		t.Fatalf("GetNext returned %d with every ident taken", ident)
	}
}

// The next client does not get the address a closed session just had.
func TestClosedSessionAddressIsNotReusedAtOnce(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	seen := make(map[string]bool)

	for i := range 3 * testPortCount {
		session, _ := m.startSession(t, connectMessage("alice", "alice-pass"))

		if seen[session.Address()] {
			t.Fatalf("session %d got %s again", i, session.Address())
		}

		seen[session.Address()] = true

		m.DeleteSession(session, "alice")
	}

	if len(m.addressManager.taken) != 0 || m.freePorts() != testPortCount {
		t.Fatalf("%d addresses taken, %d of %d ports free after every session closed", len(m.addressManager.taken), m.freePorts(), testPortCount)
	}
}

// Freeing a session twice must not free an address another session holds.
func TestFreeSessionTwice(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())

	session, err := m.CreateSession(connectMessage("alice", "alice-pass"), "198.51.100.7", "203.0.113.1")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	m.FreeSession(session)

	m.addressManager.mux.Lock()
	m.addressManager.next = session.ident
	m.addressManager.mux.Unlock()

	other, err := m.CreateSession(connectMessage("bob", "bob-pass"), "198.51.100.8", "203.0.113.1")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if other.ident != session.ident {
		t.Fatalf("idents %d and %d differ", other.ident, session.ident)
	}

	m.FreeSession(session)

	if !m.addressManager.taken[other.ident] || m.freePorts() != testPortCount-1 {
		t.Fatal("the second free released what the other session holds")
	}
}
