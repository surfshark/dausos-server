// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"bytes"
	"errors"
	"testing"

	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
)

// Connect must refuse before it reserves anything. Connect that passes
// these checks goes on to create a real device, which unit tests cannot do.
func TestControlConnectRefused(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		msg  *models.ConnectClientMessage
		min  int
		want error
	}{
		{name: "wrong password", msg: connectMessage("alice", "wrong"), want: ErrUnauthorized},
		{name: "unknown user", msg: connectMessage("mallory", "alice-pass"), want: ErrUnauthorized},
		{name: "empty credentials", msg: connectMessage("", ""), want: ErrUnauthorized},
		{
			name: "protocol version too old",
			msg: func() *models.ConnectClientMessage {
				msg := connectMessage("alice", "alice-pass")
				msg.ProtocolVersion = ProtocolVersion0

				return msg
			}(),
			min:  ProtocolVersion1,
			want: ErrUnsupportedProtocolVersion,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := testOptions()
			opts.MinProtocolVersion = tc.min

			m := newTestManager(t, opts)
			control := NewDefaultControl(m.SessionManager)

			if _, err := control.Connect(tc.msg, "198.51.100.7", "203.0.113.1"); !errors.Is(err, tc.want) {
				t.Fatalf("Connect returned %v, want %v", err, tc.want)
			}

			if got := m.auth.lastClientAddr(); got != "198.51.100.7" {
				t.Fatalf("authorization was given client address %q, want the client's", got)
			}

			if m.freePorts() != testPortCount {
				t.Fatalf("%d of %d ports free after a refused connect", m.freePorts(), testPortCount)
			}

			if err := m.incrementSessionCount(tc.msg.Username); err != nil {
				t.Fatalf("a refused connect used a session slot: %v", err)
			}
		})
	}
}

func TestControlRekey(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	control := NewDefaultControl(m.SessionManager)
	session, dev := m.startSession(t, connectMessage("alice", "alice-pass"))
	firstControlKey := session.controlKey

	t.Run("refused", func(t *testing.T) {
		for _, tc := range []struct {
			name               string
			username, password string
			sessionID          string
			want               error
		}{
			{"unknown session", "alice", "alice-pass", "no-such-session", ErrNotFound},
			{"wrong password", "alice", "wrong", session.sessionID, ErrUnauthorized},
			{"another user", "bob", "bob-pass", session.sessionID, ErrUnauthorized},
		} {
			msg, _ := rekeyMessage(t, session, tc.username, tc.password)
			msg.SessionID = tc.sessionID

			if _, err := control.Rekey(msg, "198.51.100.7"); !errors.Is(err, tc.want) {
				t.Errorf("%s: Rekey returned %v, want %v", tc.name, err, tc.want)
			}
		}

		msg, _ := rekeyMessage(t, session, "alice", "alice-pass")
		msg.ControlKey = bytes.Repeat([]byte{0xff}, 32)

		if _, err := control.Rekey(msg, "198.51.100.7"); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("wrong control key: Rekey returned %v, want %v", err, ErrUnauthorized)
		}

		if len(dev.installed()) != 0 {
			t.Fatal("a refused rekey changed the session key")
		}
	})

	t.Run("accepted", func(t *testing.T) {
		msg, sender := rekeyMessage(t, session, "alice", "alice-pass")

		resp, err := control.Rekey(msg, "198.51.100.7")
		if err != nil {
			t.Fatalf("Rekey: %v", err)
		}

		// Authorization is asked with the address the rekey came from.
		if got := m.auth.lastClientAddr(); got != "198.51.100.7" {
			t.Fatalf("authorization was given client address %q, want the one the rekey came from", got)
		}

		secret, err := sender.FinishExchange(resp.CurvePublic, resp.CipherText)
		if err != nil {
			t.Fatalf("finish exchange: %v", err)
		}

		installed := dev.installed()
		if len(installed) != 1 || !bytes.Equal(installed[0], secret) {
			t.Fatal("the client cannot derive the key the server installed")
		}

		if err = encryption.VerifyConfirmation(
			secret, resp.ConfirmationTag, encryption.AlgorithmAES256GCM, resp.CurvePublic, resp.CipherText,
		); err != nil {
			t.Fatalf("the client cannot verify the confirmation tag: %v", err)
		}

		controlKey, err := encryption.ControlKey(secret, encryption.AlgorithmAES256GCM)
		if err != nil {
			t.Fatalf("control key: %v", err)
		}

		if !bytes.Equal(session.controlKey, controlKey) {
			t.Fatal("the session does not hold the control key of the new secret")
		}

		if resp.SessionID != session.sessionID || resp.InternalAddress != session.Address() {
			t.Fatalf("rekey answer %+v does not describe the session", *resp)
		}
	})

	// A second rekey straight after the first is refused and the key does
	// not change.
	t.Run("too soon", func(t *testing.T) {
		msg, _ := rekeyMessage(t, session, "alice", "alice-pass")

		if _, err := control.Rekey(msg, "198.51.100.7"); !errors.Is(err, ErrRekeyTooSoon) {
			t.Fatalf("Rekey straight after another returned %v, want %v", err, ErrRekeyTooSoon)
		}

		if len(dev.installed()) != 1 {
			t.Fatal("a rekey refused for coming too soon changed the session key")
		}
	})

	// A control key is good for one rekey.
	t.Run("old control key", func(t *testing.T) {
		m.allowRekey(session)

		msg, _ := rekeyMessage(t, session, "alice", "alice-pass")
		msg.ControlKey = firstControlKey

		if _, err := control.Rekey(msg, "198.51.100.7"); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("Rekey with the previous control key returned %v, want %v", err, ErrUnauthorized)
		}

		if len(dev.installed()) != 1 {
			t.Fatal("a rekey with the previous control key changed the session key")
		}
	})

	// Authorization is asked again on every rekey, so closing an account
	// ends its sessions at the next rekey at the latest.
	t.Run("account revoked", func(t *testing.T) {
		m.allowRekey(session)
		m.auth.revoke("alice")

		msg, _ := rekeyMessage(t, session, "alice", "alice-pass")

		if _, err := control.Rekey(msg, "198.51.100.7"); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("Rekey for a revoked account returned %v, want %v", err, ErrUnauthorized)
		}

		if len(dev.installed()) != 1 {
			t.Fatal("a revoked account got a new key")
		}
	})
}

func TestControlDisconnect(t *testing.T) {
	t.Parallel()

	m := newTestManager(t, testOptions())
	control := NewDefaultControl(m.SessionManager)
	session, dev := m.startSession(t, connectMessage("alice", "alice-pass"))
	sessionID, controlKey := session.sessionID, session.controlKey

	// Nobody but the owner can end a session, and the answer does not say
	// whether the session exists.
	for _, msg := range []*models.DisconnectClientMessage{
		{SessionID: "no-such-session", Username: "alice", ControlKey: controlKey},
		{SessionID: sessionID, Username: "alice", ControlKey: bytes.Repeat([]byte{0xff}, 32)},
		{SessionID: sessionID, Username: "alice"},
		{SessionID: sessionID, Username: "bob", ControlKey: controlKey},
		{},
	} {
		if err := control.Disconnect(msg); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("Disconnect(%+v) returned %v, want %v", *msg, err, ErrUnauthorized)
		}
	}

	if dev.stopCount() != 0 {
		t.Fatal("a refused disconnect stopped the session")
	}

	if err := control.Disconnect(&models.DisconnectClientMessage{SessionID: sessionID, Username: "alice", ControlKey: controlKey}); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}

	if dev.stopCount() != 1 || m.freePorts() != testPortCount {
		t.Fatalf("after disconnect: device stopped %d times, %d of %d ports free", dev.stopCount(), m.freePorts(), testPortCount)
	}

	if err := control.Disconnect(&models.DisconnectClientMessage{SessionID: sessionID, Username: "alice", ControlKey: controlKey}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("second Disconnect returned %v, want %v", err, ErrUnauthorized)
	}
}
