// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
	"github.com/surfshark/dausos-crypto/exchange"
)

// rekeyMessage starts a client-side exchange and returns the message a client
// would send, with the sender that finishes it.
func rekeyMessage(t *testing.T, session *Session, username, password string) (*models.RekeyClientMessage, *exchange.ExchangeSender) {
	t.Helper()

	sender, err := exchange.NewExchangeSender(testLabel)
	if err != nil {
		t.Fatalf("new exchange sender: %v", err)
	}

	curve, kem, err := sender.StartExchange()
	if err != nil {
		t.Fatalf("start exchange: %v", err)
	}

	return &models.RekeyClientMessage{
		SessionID:   session.sessionID,
		Username:    username,
		Password:    password,
		CurvePublic: curve,
		KemPublic:   kem,
		ControlKey:  session.controlKey,
	}, sender
}

func TestNewSessionManagerValidates(t *testing.T) {
	t.Parallel()

	ports := &PortManager{PortFrom: testPortFrom, PortTo: testPortTo}
	if err := ports.Construct(); err != nil {
		t.Fatalf("Construct: %v", err)
	}

	addresses := func(subnet string) *AddressManager {
		a := &AddressManager{Subnet: subnet}
		if err := a.Construct(); err != nil {
			t.Fatalf("Construct: %v", err)
		}

		return a
	}

	invalid := testOptions()
	invalid.SharedAEADLabel = ""

	if _, err := NewSessionManager(nil, ports, addresses(testSubnet), newFakeAuth()); err == nil {
		t.Error("nil options accepted")
	}

	if _, err := NewSessionManager(testOptions(), nil, addresses(testSubnet), newFakeAuth()); err == nil {
		t.Error("nil port manager accepted")
	}

	if _, err := NewSessionManager(testOptions(), ports, nil, newFakeAuth()); err == nil {
		t.Error("nil address manager accepted")
	}

	if _, err := NewSessionManager(testOptions(), ports, addresses(testSubnet), nil); err == nil {
		t.Error("nil authorization accepted")
	}

	if _, err := NewSessionManager(invalid, ports, addresses(testSubnet), newFakeAuth()); err == nil {
		t.Error("invalid options accepted")
	}

	// A /28 holds 7 sessions and the port range allows 10.
	if _, err := NewSessionManager(testOptions(), ports, addresses("10.8.0.0/28"), newFakeAuth()); err == nil {
		t.Error("a subnet too small for the port range accepted")
	}

	// A /27 holds 15.
	if _, err := NewSessionManager(testOptions(), ports, addresses("10.8.0.0/27"), newFakeAuth()); err != nil {
		t.Errorf("a subnet large enough for the port range refused: %v", err)
	}

	if _, err := NewSessionManager(testOptions(), ports, &AddressManager{Subnet: testSubnet}, newFakeAuth()); err == nil {
		t.Error("an address manager that was not constructed accepted")
	}

	// The smallest setup: one port and a /30, which is one /31.
	onePort := &PortManager{PortFrom: testPortFrom, PortTo: testPortFrom}
	if err := onePort.Construct(); err != nil {
		t.Fatalf("Construct: %v", err)
	}

	m, err := NewSessionManager(testOptions(), onePort, addresses("10.8.0.0/30"), newFakeAuth())
	if err != nil {
		t.Fatalf("one port with a /30 refused: %v", err)
	}

	session, err := m.CreateSession(connectMessage("alice", "alice-pass"), "198.51.100.7", "203.0.113.1")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if session.address != "10.8.0.2/31" || session.internalAddress != "10.8.0.3/31" {
		t.Fatalf("session got %s and %s", session.address, session.internalAddress)
	}
}

func TestCreateSession(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())

	msg := connectMessage("alice", "alice-pass")
	msg.ExpectedMultistream = 2

	session, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if len(session.sessionID) != 64 {
		t.Errorf("session id %q is not 32 bytes of hex", session.sessionID)
	}

	if len(session.ports) != 2 || m.freePorts() != testPortCount-2 {
		t.Errorf("session holds ports %v, %d ports left free", session.ports, m.freePorts())
	}

	if session.ClientIP() != "198.51.100.7" || session.ClientExitIP() != "203.0.113.1" {
		t.Errorf("client ip %q, exit ip %q", session.ClientIP(), session.ClientExitIP())
	}

	if session.protocolVersion != ProtocolVersionLatest || session.algorithm != encryption.AlgorithmAES256GCM {
		t.Errorf("protocol version %d, algorithm %d", session.protocolVersion, session.algorithm)
	}

	// The client's address and the server's end are one /31 inside the subnet.
	clientIP, pair, err := net.ParseCIDR(session.Address())
	if err != nil {
		t.Fatalf("client address %q: %v", session.Address(), err)
	}

	serverIP, _, err := net.ParseCIDR(session.internalAddress)
	if err != nil {
		t.Fatalf("server address %q: %v", session.internalAddress, err)
	}

	if !m.addressManager.subnet.Contains(clientIP) || !pair.Contains(serverIP) || clientIP.Equal(serverIP) {
		t.Errorf("addresses %s and %s are not a /31 pair inside %s", session.Address(), session.internalAddress, m.addressManager.subnet)
	}

	other, err := m.CreateSession(connectMessage("bob", "bob-pass"), "198.51.100.8", "203.0.113.1")
	if err != nil {
		t.Fatalf("second CreateSession: %v", err)
	}

	if other.sessionID == session.sessionID {
		t.Error("two sessions share an id")
	}

	if other.Address() == session.Address() || other.internalAddress == session.internalAddress {
		t.Errorf("two sessions share an address: %s / %s", session.Address(), other.Address())
	}

	for _, port := range other.ports {
		if slices.Contains(session.ports, port) {
			t.Errorf("two sessions share port %d", port)
		}
	}
}

// The client asks for a number of streams; the server decides.
func TestCreateSessionMultistream(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		requested int
		want      int
	}{
		{-1, 1},
		{0, 1},
		{1, 1},
		{3, 3},
		{4, 4},
		{5, 4},
		{1000, 4},
	} {
		m := newTestManager(t, testOptions())

		msg := connectMessage("alice", "alice-pass")
		msg.ExpectedMultistream = tc.requested

		session, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1")
		if err != nil {
			t.Fatalf("CreateSession(multistream %d): %v", tc.requested, err)
		}

		if len(session.ports) != tc.want {
			t.Errorf("multistream %d got %d ports, want %d", tc.requested, len(session.ports), tc.want)
		}
	}
}

// A session that cannot be created must not keep the ports it reserved.
func TestCreateSessionFailureFreesPorts(t *testing.T) {
	t.Parallel()

	t.Run("protocol version too old", func(t *testing.T) {
		t.Parallel()

		opts := testOptions()
		opts.MinProtocolVersion = ProtocolVersionLatest
		m := newTestManager(t, opts)

		msg := connectMessage("alice", "alice-pass")
		msg.ProtocolVersion = ProtocolVersionLatest - 1

		if _, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1"); !errors.Is(err, ErrUnsupportedProtocolVersion) {
			t.Fatalf("CreateSession returned %v, want %v", err, ErrUnsupportedProtocolVersion)
		}

		if m.freePorts() != testPortCount {
			t.Fatalf("%d of %d ports free after a refused session", m.freePorts(), testPortCount)
		}
	})

	t.Run("ports exhausted", func(t *testing.T) {
		t.Parallel()

		m := newTestManager(t, testOptions())

		msg := connectMessage("alice", "alice-pass")
		msg.ExpectedMultistream = 4

		for range 2 { // 8 of 10 ports
			if _, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1"); err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
		}

		if _, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1"); err == nil {
			t.Fatal("CreateSession reserved 4 ports with 2 free")
		}

		if m.freePorts() != 2 {
			t.Fatalf("%d ports free, want 2", m.freePorts())
		}

		// The refused session held no address, so it must not free one.
		if len(m.addressManager.taken) != 2 {
			t.Fatalf("%d addresses taken, want 2", len(m.addressManager.taken))
		}
	})
}

func TestSessionLookup(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	session, _ := m.startSession(t, connectMessage("alice", "alice-pass"))

	other, _ := m.startSession(t, connectMessage("bob", "bob-pass"))

	for _, tc := range []struct {
		name                string
		sessionID, username string
		controlKey          []byte
		want                error
	}{
		{"owner", session.sessionID, "alice", session.controlKey, nil},
		{"unknown session", "no-such-session", "alice", session.controlKey, ErrNotFound},
		{"empty session id", "", "alice", session.controlKey, ErrNotFound},
		{"wrong control key", session.sessionID, "alice", bytes.Repeat([]byte{0xff}, 32), ErrUnauthorized},
		{"short control key", session.sessionID, "alice", session.controlKey[:31], ErrUnauthorized},
		{"no control key", session.sessionID, "alice", nil, ErrUnauthorized},
		{"another user with their own control key", session.sessionID, "bob", other.controlKey, ErrUnauthorized},
		{"another user with the owner's control key", session.sessionID, "bob", session.controlKey, ErrUnauthorized},
		{"the owner with another session's control key", session.sessionID, "alice", other.controlKey, ErrUnauthorized},
	} {
		got, err := m.Session(tc.sessionID, tc.username, tc.controlKey)

		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.want)
		}

		if (tc.want == nil) != (got == session) {
			t.Errorf("%s: returned session %v", tc.name, got)
		}
	}
}

func TestSessionLimit(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions()) // limit 2

	first, _ := m.startSession(t, connectMessage("alice", "alice-pass"))
	m.startSession(t, connectMessage("alice", "alice-pass"))

	if err := m.incrementSessionCount("alice"); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("third session for one user: %v, want %v", err, ErrSessionLimit)
	}

	// The limit is per user.
	m.startSession(t, connectMessage("bob", "bob-pass"))

	// Ending a session gives the slot back, once.
	m.DeleteSession(first, "alice")
	m.DeleteSession(first, "alice")

	if err := m.incrementSessionCount("alice"); err != nil {
		t.Fatalf("slot not returned after a session ended: %v", err)
	}

	if err := m.incrementSessionCount("alice"); !errors.Is(err, ErrSessionLimit) {
		t.Fatalf("deleting one session twice returned two slots: %v", err)
	}

	// A slot taken for a session that then fails to start is given back.
	m.decrementSessionCount("alice")

	if err := m.incrementSessionCount("alice"); err != nil {
		t.Fatalf("slot not returned after a failed start: %v", err)
	}
}

func TestDeleteSession(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())

	msg := connectMessage("alice", "alice-pass")
	msg.ExpectedMultistream = 3

	session, dev := m.startSession(t, msg)
	kept, keptDev := m.startSession(t, connectMessage("bob", "bob-pass"))

	sessionID, address := session.sessionID, session.Address()

	m.DeleteSession(session, "alice")

	if _, err := m.Session(sessionID, "alice", session.controlKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session lookup: %v, want %v", err, ErrNotFound)
	}

	if dev.stopCount() != 1 {
		t.Fatalf("device stopped %d times, want 1", dev.stopCount())
	}

	if m.freePorts() != testPortCount-1 {
		t.Fatalf("%d ports free, want all but the other session's one", m.freePorts())
	}

	stopped := nextAccounting(t, "stop", m.auth.stopped)
	if stopped.Username != "alice" || stopped.SessionID != sessionID || stopped.InternalIP != address ||
		stopped.ExtAddr != "198.51.100.7" || stopped.ExitIP != "203.0.113.1" {
		t.Fatalf("stop accounting %+v", *stopped)
	}

	// Deleting again does nothing.
	m.DeleteSession(session, "alice")

	if dev.stopCount() != 1 {
		t.Fatalf("device stopped %d times after a second delete", dev.stopCount())
	}

	// The other session is untouched.
	if _, err := m.Session(kept.sessionID, "bob", kept.controlKey); err != nil || keptDev.stopCount() != 0 {
		t.Fatalf("deleting one session disturbed another: %v", err)
	}
}

// A session is dropped once it is past its expiry plus the grace period.
func TestCleanup(t *testing.T) {
	t.Parallel()

	opts := testOptions()
	opts.SessionLimit = 10
	m := newTestManager(t, opts)

	grace := time.Duration(opts.SessionGraceTimeInSeconds) * time.Second

	live, liveDev := m.startSession(t, connectMessage("alice", "alice-pass"))
	inGrace, inGraceDev := m.startSession(t, connectMessage("alice", "alice-pass"))
	expired, expiredDev := m.startSession(t, connectMessage("alice", "alice-pass"))

	inGrace.expires = time.Now().Add(-grace + time.Minute)
	expired.expires = time.Now().Add(-grace - time.Minute)
	expiredID := expired.sessionID

	m.cleanup()

	if _, err := m.Session(expiredID, "alice", expired.controlKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session lookup: %v, want %v", err, ErrNotFound)
	}

	if expiredDev.stopCount() != 1 {
		t.Fatalf("expired session's device stopped %d times, want 1", expiredDev.stopCount())
	}

	// Nobody sent the username this time, and the session does not keep it.
	if stopped := nextAccounting(t, "stop", m.auth.stopped); stopped.SessionID != expiredID || stopped.Username != "" {
		t.Fatalf("stop accounting for session %q, user %q, want the expired one and no user", stopped.SessionID, stopped.Username)
	}

	for _, s := range []*Session{live, inGrace} {
		if _, err := m.Session(s.sessionID, "alice", s.controlKey); err != nil {
			t.Fatalf("cleanup removed a session that had not expired: %v", err)
		}
	}

	if liveDev.stopCount() != 0 || inGraceDev.stopCount() != 0 {
		t.Fatal("cleanup stopped the device of a session that had not expired")
	}

	if m.freePorts() != testPortCount-2 {
		t.Fatalf("%d ports free, want %d", m.freePorts(), testPortCount-2)
	}

	// Running it again changes nothing.
	m.cleanup()

	if expiredDev.stopCount() != 1 {
		t.Fatal("cleanup destroyed a session twice")
	}
}

func TestRekeySession(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	session, dev := m.startSession(t, connectMessage("alice", "alice-pass"))

	session.expires = time.Now().Add(time.Minute)

	msg, sender := rekeyMessage(t, session, "alice", "alice-pass")

	results, err := m.RekeySession(session, msg, "198.51.100.99")
	if err != nil {
		t.Fatalf("RekeySession: %v", err)
	}

	clientSecret, err := sender.FinishExchange(results.CurvePublic, results.KemCT)
	if err != nil {
		t.Fatalf("finish exchange: %v", err)
	}

	if !bytes.Equal(clientSecret, results.Secret) {
		t.Fatal("client and server derived different secrets")
	}

	installed := dev.installed()
	if len(installed) != 1 || !bytes.Equal(installed[0], results.Secret) {
		t.Fatal("the device did not get the new secret")
	}

	if dev.algs[0] != encryption.AlgorithmAES256GCM {
		t.Fatalf("the device got algorithm %d", dev.algs[0])
	}

	controlKey, err := encryption.ControlKey(results.Secret, encryption.AlgorithmAES256GCM)
	if err != nil {
		t.Fatalf("control key: %v", err)
	}

	if !bytes.Equal(session.controlKey, controlKey) {
		t.Fatal("the session does not hold the control key of the new secret")
	}

	if until := time.Until(session.expires); until < 59*time.Minute || until > 61*time.Minute {
		t.Fatalf("session now expires in %v, want about an hour", until)
	}

	if session.ClientIP() != "198.51.100.99" {
		t.Fatalf("client ip %q, want the address the rekey came from", session.ClientIP())
	}

	if hb := nextAccounting(t, "heartbeat", m.auth.heartbeats); hb.SessionID != session.sessionID || hb.ExtAddr != "198.51.100.99" {
		t.Fatalf("heartbeat accounting %+v", *hb)
	}

	m.allowRekey(session)

	t.Run("bad keys", func(t *testing.T) {
		bad, _ := rekeyMessage(t, session, "alice", "alice-pass")
		bad.KemPublic = bad.KemPublic[:10]

		if _, err := m.RekeySession(session, bad, "198.51.100.99"); err == nil {
			t.Fatal("RekeySession accepted a truncated KEM key")
		}

		if len(dev.installed()) != 1 {
			t.Fatal("the device got a key from a failed exchange")
		}
	})

	t.Run("device refuses", func(t *testing.T) {
		dev.updateEncryptionErr = errors.New("secret is already installed")
		defer func() { dev.updateEncryptionErr = nil }()

		before := session.expires
		again, _ := rekeyMessage(t, session, "alice", "alice-pass")

		if _, err := m.RekeySession(session, again, "198.51.100.99"); !errors.Is(err, dev.updateEncryptionErr) {
			t.Fatalf("RekeySession returned %v, want %v", err, dev.updateEncryptionErr)
		}

		if !session.expires.Equal(before) {
			t.Fatal("a failed rekey extended the session")
		}

		if !bytes.Equal(session.controlKey, controlKey) {
			t.Fatal("a failed rekey replaced the control key")
		}
	})

	t.Run("session already gone", func(t *testing.T) {
		m.DeleteSession(session, "alice")

		gone, _ := rekeyMessage(t, session, "alice", "alice-pass")

		if _, err := m.RekeySession(session, gone, "198.51.100.99"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RekeySession on a deleted session: %v, want %v", err, ErrNotFound)
		}

		if len(dev.installed()) != 1 {
			t.Fatal("a deleted session's device got a new key")
		}
	})
}

func TestRekeySessionTooSoon(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	session, dev := m.startSession(t, connectMessage("alice", "alice-pass"))

	rekey := func() error {
		msg, _ := rekeyMessage(t, session, "alice", "alice-pass")
		_, err := m.RekeySession(session, msg, "198.51.100.7")

		return err
	}

	// A rekey that fails does not count.
	dev.updateEncryptionErr = errors.New("secret is already installed")

	if err := rekey(); err == nil {
		t.Fatal("RekeySession succeeded although the device refused the key")
	}

	dev.updateEncryptionErr = nil

	if err := rekey(); err != nil {
		t.Fatalf("RekeySession after a failed rekey returned %v", err)
	}

	// One that succeeds does, until the gap has passed.
	if err := rekey(); !errors.Is(err, ErrRekeyTooSoon) {
		t.Fatalf("RekeySession straight after a rekey returned %v, want %v", err, ErrRekeyTooSoon)
	}

	session.rekeyed = time.Now().Add(-minRekeyGap + time.Second)

	if err := rekey(); !errors.Is(err, ErrRekeyTooSoon) {
		t.Fatalf("RekeySession a second before the gap has passed returned %v, want %v", err, ErrRekeyTooSoon)
	}

	session.rekeyed = time.Now().Add(-minRekeyGap)

	if err := rekey(); err != nil {
		t.Fatalf("RekeySession after the gap returned %v", err)
	}
}

func TestSessionMessage(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	session, _ := m.startSession(t, connectMessage("alice", "alice-pass"))

	ex := &exchange.ExchangeResults{
		CurvePublic: []byte("curve"),
		KemCT:       []byte("ciphertext"),
		Secret:      bytes.Repeat([]byte{7}, 32),
	}

	got, err := m.SessionMessage(session, ex)
	if err != nil {
		t.Fatalf("SessionMessage: %v", err)
	}

	if err = encryption.VerifyConfirmation(
		ex.Secret, got.ConfirmationTag, encryption.AlgorithmAES256GCM, ex.CurvePublic, ex.KemCT,
	); err != nil {
		t.Fatalf("the client cannot verify the confirmation tag: %v", err)
	}

	want := &models.SessionServerMessage{
		ExitIP:               "203.0.113.1",
		Ports:                session.ports,
		InternalAddress:      session.Address(),       // the client's tunnel address
		ServerAddress:        session.internalAddress, // the server's end
		SessionID:            session.sessionID,
		CurvePublic:          []byte("curve"),
		CipherText:           []byte("ciphertext"),
		TunnelMTU:            core.MaxTunnelMTU(1500, encryption.AlgorithmAES256GCM),
		RekeyIntervalSeconds: 3600,
		RekeyGracePeriod:     300,
		ProtocolVersion:      ProtocolVersionLatest,
	}

	if got.ExitIP != want.ExitIP || !slices.Equal(got.Ports, want.Ports) ||
		got.InternalAddress != want.InternalAddress || got.ServerAddress != want.ServerAddress ||
		got.SessionID != want.SessionID || !bytes.Equal(got.CurvePublic, want.CurvePublic) ||
		!bytes.Equal(got.CipherText, want.CipherText) || got.TunnelMTU != want.TunnelMTU ||
		got.RekeyIntervalSeconds != want.RekeyIntervalSeconds || got.RekeyGracePeriod != want.RekeyGracePeriod ||
		got.ProtocolVersion != want.ProtocolVersion {
		t.Fatalf("session message\n got %+v\nwant %+v", *got, *want)
	}
}
