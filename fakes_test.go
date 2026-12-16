// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
	"github.com/surfshark/dausos-server/auth"
)

const (
	testLabel   = "test-label"
	testTimeout = 5 * time.Second

	testPortFrom = 7000
	testPortTo   = 7009
)

// testOptions returns options that pass Valid. The cleanup ticker is set far
// away: tests call cleanup themselves.
func testOptions() *Options {
	return &Options{
		BindAddress:                    "127.0.0.1",
		SharedAEADLabel:                testLabel,
		SessionExpirationTimeInSeconds: 3600,
		SessionGraceTimeInSeconds:      300,
		CleanupTickerTimeInSeconds:     3600,
		SessionLimit:                   2,
		MaxMultistream:                 4,
		MaxEncryptTransportCount:       4,
		MaxDecryptTransportCount:       4,
		MaxTUNReaderCount:              8,
		MaxUDPReaderCount:              8,
		ReadHeaderTimeout:              5,
		ReadTimeout:                    5,
		WriteTimeout:                   5,
		RequestsPerMinute:              6000,
		RequestBurst:                   100,
		HandshakesPerMinute:            6000,
		HandshakeBurst:                 100,
	}
}

// fakeAuth is an auth.Authorization backed by a user map. It records the
// client address it was last asked about, and the accounting calls, which the
// session manager makes from its own goroutines.
type fakeAuth struct {
	mux        sync.Mutex
	users      map[string]string
	clientAddr string

	started    chan *auth.SessionRequest
	stopped    chan *auth.SessionRequest
	heartbeats chan *auth.SessionRequest
}

func newFakeAuth() *fakeAuth {
	return &fakeAuth{
		users:      map[string]string{"alice": "alice-pass", "bob": "bob-pass"},
		started:    make(chan *auth.SessionRequest, 16),
		stopped:    make(chan *auth.SessionRequest, 16),
		heartbeats: make(chan *auth.SessionRequest, 16),
	}
}

func (a *fakeAuth) Authorize(req *auth.AuthRequest) (bool, error) {
	a.mux.Lock()
	defer a.mux.Unlock()

	a.clientAddr = req.ClientAddr

	password, ok := a.users[req.Username]

	return ok && password == req.Password, nil
}

// lastClientAddr returns the client address of the last authorization request.
func (a *fakeAuth) lastClientAddr() string {
	a.mux.Lock()
	defer a.mux.Unlock()

	return a.clientAddr
}

// revoke removes a user, as when an account is closed while a session runs.
func (a *fakeAuth) revoke(username string) {
	a.mux.Lock()
	defer a.mux.Unlock()

	delete(a.users, username)
}

func (a *fakeAuth) SessionStarted(r *auth.SessionRequest) error   { a.started <- r; return nil }
func (a *fakeAuth) SessionStopped(r *auth.SessionRequest) error   { a.stopped <- r; return nil }
func (a *fakeAuth) SessionHeartbeat(r *auth.SessionRequest) error { a.heartbeats <- r; return nil }

// next returns the next accounting call on c, failing the test if none arrives.
func nextAccounting(t *testing.T, what string, c <-chan *auth.SessionRequest) *auth.SessionRequest {
	t.Helper()

	select {
	case r := <-c:
		return r
	case <-time.After(testTimeout):
		t.Fatalf("timed out waiting for the %s accounting call", what)

		return nil
	}
}

// fakeDevice is a core.Device that records what the session asks of it.
type fakeDevice struct {
	updateEncryptionErr error

	mux     sync.Mutex
	stops   int
	secrets [][]byte
	algs    []encryption.Algorithm
}

func (d *fakeDevice) Start() error { return nil }

func (d *fakeDevice) Stop() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	d.stops++

	return nil
}

func (d *fakeDevice) UpdateEncryption(c *core.DeviceEncryptionConfig) error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.updateEncryptionErr != nil {
		return d.updateEncryptionErr
	}

	d.secrets = append(d.secrets, bytes.Clone(c.Secret))
	d.algs = append(d.algs, c.Algorithm)

	return nil
}

func (d *fakeDevice) UpdateConn(*core.DeviceDynamicConnConfig) error { return nil }
func (d *fakeDevice) SetInterceptor(core.Interceptor) error          { return nil }
func (d *fakeDevice) RemoveInterceptor() error                       { return nil }
func (d *fakeDevice) Stats() (core.Stats, error)                     { return core.Stats{}, nil }

func (d *fakeDevice) stopCount() int {
	d.mux.Lock()
	defer d.mux.Unlock()

	return d.stops
}

func (d *fakeDevice) installed() [][]byte {
	d.mux.Lock()
	defer d.mux.Unlock()

	return append([][]byte(nil), d.secrets...)
}

// testManager is a SessionManager with its collaborators.
type testManager struct {
	*SessionManager

	auth  *fakeAuth
	ports *PortManager
}

func newTestManager(t *testing.T, opts *Options) *testManager {
	t.Helper()

	ports := &PortManager{PortFrom: testPortFrom, PortTo: testPortTo}
	if err := ports.Construct(); err != nil {
		t.Fatalf("construct port manager: %v", err)
	}

	addresses := &AddressManager{Subnet: testSubnet}
	if err := addresses.Construct(); err != nil {
		t.Fatalf("construct address manager: %v", err)
	}

	authorization := newFakeAuth()

	m, err := NewSessionManager(opts, ports, addresses, authorization)
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	return &testManager{SessionManager: m, auth: authorization, ports: ports}
}

func connectMessage(username, password string) *models.ConnectClientMessage {
	return &models.ConnectClientMessage{
		Username:            username,
		Password:            password,
		EncryptionAlgorithm: int(encryption.AlgorithmAES256GCM),
		ProtocolVersion:     ProtocolVersionLatest,
	}
}

// startSession stores a running session the way StartSession does, with a
// fake device in place of the real one, which needs a TUN and root.
func (m *testManager) startSession(t *testing.T, msg *models.ConnectClientMessage) (*Session, *fakeDevice) {
	t.Helper()

	session, err := m.CreateSession(msg, "198.51.100.7", "203.0.113.1")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if err = m.incrementSessionCount(msg.Username); err != nil {
		m.FreeSession(session)
		t.Fatalf("take session slot: %v", err)
	}

	dev := &fakeDevice{}
	session.device = dev
	session.controlKey = bytes.Repeat([]byte{byte(session.ident)}, 32)
	m.addSession(session)

	return session, dev
}

// allowRekey makes session look as if its last rekey was long ago, so that
// the next one is not refused for coming too soon.
func (m *testManager) allowRekey(session *Session) {
	m.sessionsMux.Lock()
	defer m.sessionsMux.Unlock()

	session.rekeyed = time.Time{}
}

// freePorts reports how many ports can still be reserved.
func (m *testManager) freePorts() int {
	m.ports.mux.Lock()
	defer m.ports.mux.Unlock()

	free := 0

	for _, taken := range m.ports.portCache {
		if !taken {
			free++
		}
	}

	return free
}

const (
	testPortCount = testPortTo - testPortFrom + 1
	testSubnet    = "10.8.0.0/16"
)
