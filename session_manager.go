// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/encryption"
	"github.com/surfshark/dausos-crypto/exchange"
	"github.com/surfshark/dausos-server/auth"
)

type SessionManager struct {
	authorization  auth.Authorization
	portManager    *PortManager
	addressManager *AddressManager

	opts *Options

	sessions          map[string]*Session
	sessionCountCache map[[sha256.Size]byte]int // username hash:count

	sessionsMux sync.Mutex
}

func NewSessionManager(
	opts *Options,
	portManager *PortManager,
	addressManager *AddressManager,
	authorization auth.Authorization,
) (*SessionManager, error) {
	if opts == nil {
		return nil, errors.New("options are required")
	}

	if portManager == nil {
		return nil, errors.New("port manager is required")
	}

	if addressManager == nil {
		return nil, errors.New("address manager is required")
	}

	if authorization == nil {
		return nil, errors.New("authorization is required")
	}

	if err := opts.Valid(); err != nil {
		return nil, fmt.Errorf("opts: %w", err)
	}

	// Every port may be a session, and every session needs an address.
	if ports := portManager.PortTo - portManager.PortFrom + 1; int(addressManager.count) < ports {
		return nil, fmt.Errorf(
			"internal subnet %s holds %d sessions, the port range needs %d",
			addressManager.Subnet, addressManager.count, ports,
		)
	}

	sessionManager := &SessionManager{
		authorization:     authorization,
		portManager:       portManager,
		addressManager:    addressManager,
		sessions:          make(map[string]*Session),
		sessionCountCache: make(map[[sha256.Size]byte]int),
		opts:              opts,
	}

	go func() {
		log.Debug("starting cleanup ticker subroutine")

		t := time.NewTicker(time.Duration(opts.CleanupTickerTimeInSeconds) * time.Second)
		defer t.Stop()

		for range t.C {
			sessionManager.cleanup()
		}
	}()

	return sessionManager, nil
}

// Session returns the session after checking the username and control key.
func (p *SessionManager) Session(sessionID, username string, controlKey []byte) (*Session, error) {
	p.sessionsMux.Lock()
	defer p.sessionsMux.Unlock()

	session, ok := p.sessions[sessionID]
	if !ok {
		return nil, ErrNotFound
	}

	okUser := session.VerifyUsername(username)
	okKey := session.VerifyControlKey(controlKey)

	if !okUser || !okKey {
		return nil, ErrUnauthorized
	}

	return session, nil
}

// CreateSession builds a session, reserves its ports, and assigns tunnel addresses.
func (p *SessionManager) CreateSession(d *models.ConnectClientMessage, clientIP, clientExitIP string) (*Session, error) {
	version, err := negotiateProtocolVersion(d.ProtocolVersion, p.opts.MinProtocolVersion)
	if err != nil {
		return nil, err
	}

	session, err := NewSession(
		d.Username,
		clientIP,
		clientExitIP,
		p.opts.SessionExpirationTimeInSeconds,
		encryption.Algorithm(d.EncryptionAlgorithm),
		version,
	)
	if err != nil {
		return nil, err
	}

	session.setData(
		d.ExpectedMultistream,
		d.LinkMTU,
		d.EncryptTransportCount,
		d.DecryptTransportCount,
		d.TUNReaderCount,
		d.UDPReaderCount,
		sessionLimits{
			streams: p.opts.MaxMultistream,
			rwc:     p.opts.MaxEncryptTransportCount,
			wwc:     p.opts.MaxDecryptTransportCount,
			tunRc:   p.opts.MaxTUNReaderCount,
			udpRc:   p.opts.MaxUDPReaderCount,
		},
	)

	ok := false
	defer func() {
		if !ok {
			p.FreeSession(session)
		}
	}()

	ports, err := p.portManager.GetNext(session.streams)
	if err != nil {
		return nil, err
	}

	session.ports = ports

	ident, err := p.addressManager.GetNext()
	if err != nil {
		return nil, err
	}

	session.ident = ident

	if err = session.SetAddresses(p.addressManager.subnet); err != nil {
		return nil, err
	}

	ok = true

	return session, nil
}

// StartSession takes a session slot, completes the handshake, binds the tunnel
// to bindAddr, and stores the session.
func (p *SessionManager) StartSession(
	session *Session,
	bindAddr string,
	d *models.ConnectClientMessage,
) (*exchange.ExchangeResults, error) {
	if err := p.incrementSessionCount(d.Username); err != nil {
		return nil, err
	}

	added := false
	defer func() {
		if !added {
			p.decrementSessionCount(d.Username)
		}
	}()

	ex, err := exchange.NewExchangeReceiver(p.opts.SharedAEADLabel)
	if err != nil {
		return nil, fmt.Errorf("new exchange: %w", err)
	}

	exResults, err := ex.AcceptExchange(d.CurvePublic, d.KemPublic)
	if err != nil {
		return nil, fmt.Errorf("accept exchange: %w", err)
	}

	controlKey, err := encryption.ControlKey(exResults.Secret, session.algorithm)
	if err != nil {
		return nil, fmt.Errorf("control key: %w", err)
	}

	if err = session.StartNewDevice(
		bindAddr,
		p.opts.InterfaceName,
		exResults.Secret,
	); err != nil {
		return nil, err
	}

	session.controlKey = controlKey

	p.addSession(session)
	added = true

	go func(req *auth.SessionRequest) {
		if accErr := p.authorization.SessionStarted(req); accErr != nil {
			log.Warn(fmt.Sprintf("radius acc fail: %v", accErr))
		}
	}(p.sessionRequest(session, d.Username))

	return exResults, nil
}

// RekeySession rotates the session key and sends an accounting heartbeat.
func (p *SessionManager) RekeySession(
	session *Session,
	d *models.RekeyClientMessage,
	clientIP string,
) (*exchange.ExchangeResults, error) {
	p.sessionsMux.Lock()
	defer p.sessionsMux.Unlock()

	if _, ok := p.sessions[session.sessionID]; !ok {
		return nil, ErrNotFound
	}

	if !session.VerifyControlKey(d.ControlKey) {
		return nil, ErrUnauthorized
	}

	if time.Since(session.rekeyed) < minRekeyGap {
		return nil, ErrRekeyTooSoon
	}

	ex, err := exchange.NewExchangeReceiver(p.opts.SharedAEADLabel)
	if err != nil {
		return nil, fmt.Errorf("new exchange: %w", err)
	}

	exResults, err := ex.AcceptExchange(d.CurvePublic, d.KemPublic)
	if err != nil {
		return nil, fmt.Errorf("accept exchange: %w", err)
	}

	controlKey, err := encryption.ControlKey(exResults.Secret, session.algorithm)
	if err != nil {
		return nil, fmt.Errorf("control key: %w", err)
	}

	if err = session.Rekey(exResults.Secret, clientIP, p.opts.SessionExpirationTimeInSeconds); err != nil {
		return nil, err
	}

	session.controlKey = controlKey

	go func(req *auth.SessionRequest) {
		if accErr := p.authorization.SessionHeartbeat(req); accErr != nil {
			log.Warn(fmt.Sprintf("radius acc fail: %v", accErr))
		}
	}(p.sessionRequest(session, d.Username))

	return exResults, nil
}

// FreeSession releases the ports and the tunnel address reserved for a session.
func (p *SessionManager) FreeSession(session *Session) {
	session.freed.Do(func() {
		p.portManager.Free(session.ports)
		p.addressManager.Free(session.ident)
	})
}

// Authorize checks the configured authorization method.
func (p *SessionManager) Authorize(req *auth.AuthRequest) error {
	ok, err := p.authorization.Authorize(req)
	if err != nil {
		return err
	}

	if !ok {
		return ErrUnauthorized
	}

	return nil
}

// DeleteSession stops the session, frees its ports, and drops it from the cache.
func (p *SessionManager) DeleteSession(session *Session, username string) {
	p.sessionsMux.Lock()
	removed := p.removeSession(session)
	p.sessionsMux.Unlock()

	if removed {
		p.destroySession(session, username)
	}
}

// SessionMessage builds the connect and rekey response for session.
func (p *SessionManager) SessionMessage(session *Session, ex *exchange.ExchangeResults) (*models.SessionServerMessage, error) {
	confirmationTag, err := encryption.Confirmation(ex.Secret, session.algorithm, ex.CurvePublic, ex.KemCT)
	if err != nil {
		return nil, fmt.Errorf("confirmation tag: %w", err)
	}

	return &models.SessionServerMessage{
		Ports:                session.ports,
		InternalAddress:      session.address,
		ServerAddress:        session.internalAddress,
		CurvePublic:          ex.CurvePublic,
		CipherText:           ex.KemCT,
		ConfirmationTag:      confirmationTag,
		SessionID:            session.sessionID,
		TunnelMTU:            session.mtu,
		RekeyIntervalSeconds: p.opts.SessionExpirationTimeInSeconds,
		RekeyGracePeriod:     p.opts.SessionGraceTimeInSeconds,
		ExitIP:               session.clientExitIP,
		ProtocolVersion:      session.protocolVersion,
	}, nil
}

// sessionRequest builds an accounting request. The session does not keep the
// username, so it comes from the client's request, and is empty when a session
// ends by expiring.
func (p *SessionManager) sessionRequest(session *Session, username string) *auth.SessionRequest {
	return &auth.SessionRequest{
		Username:   username,
		ExtAddr:    session.clientIP,
		SessionID:  session.sessionID,
		InternalIP: session.address,
		ExitIP:     session.clientExitIP,
	}
}

func (p *SessionManager) cleanup() {
	gracePeriod := time.Duration(p.opts.SessionGraceTimeInSeconds) * time.Second

	p.sessionsMux.Lock()
	var expired []*Session
	for _, session := range p.sessions {
		if time.Now().After(session.expires.Add(gracePeriod)) && p.removeSession(session) {
			expired = append(expired, session)
		}
	}
	p.sessionsMux.Unlock()

	for _, session := range expired {
		log.Info(fmt.Sprintf("session expired %v", session.sessionID))
		p.destroySession(session, "")
	}
}

func (p *SessionManager) removeSession(session *Session) bool {
	if _, ok := p.sessions[session.sessionID]; !ok {
		return false
	}

	delete(p.sessions, session.sessionID)

	p.sessionCountCache[session.usernameHash]--
	if p.sessionCountCache[session.usernameHash] <= 0 {
		delete(p.sessionCountCache, session.usernameHash)
	}

	return true
}

func (p *SessionManager) destroySession(session *Session, username string) {
	go func(req *auth.SessionRequest) {
		if err := p.authorization.SessionStopped(req); err != nil {
			log.Warn(fmt.Sprintf("radius acc stop fail: %v", err))
		}
	}(p.sessionRequest(session, username))

	session.Close()
	p.FreeSession(session)
}

func (p *SessionManager) incrementSessionCount(username string) error {
	p.sessionsMux.Lock()
	defer p.sessionsMux.Unlock()

	hash := sha256.Sum256([]byte(username))

	if p.sessionCountCache[hash] >= p.opts.SessionLimit {
		return fmt.Errorf(
			"user %x has %d active sessions: %w",
			hash,
			p.sessionCountCache[hash],
			ErrSessionLimit,
		)
	}

	p.sessionCountCache[hash]++

	return nil
}

func (p *SessionManager) decrementSessionCount(username string) {
	p.sessionsMux.Lock()
	defer p.sessionsMux.Unlock()

	hash := sha256.Sum256([]byte(username))

	p.sessionCountCache[hash]--
	if p.sessionCountCache[hash] <= 0 {
		delete(p.sessionCountCache, hash)
	}
}

func (p *SessionManager) addSession(session *Session) {
	p.sessionsMux.Lock()
	p.sessions[session.sessionID] = session
	p.sessionsMux.Unlock()
}
