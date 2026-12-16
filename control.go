// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-server/auth"
)

// Control handles connect, rekey, and disconnect for Transport.
// DefaultControl is the built-in implementation.
type Control interface {
	Connect(d *models.ConnectClientMessage, clientIP, clientExitIP string) (*models.SessionServerMessage, error)
	Rekey(d *models.RekeyClientMessage, clientIP string) (*models.SessionServerMessage, error)
	Disconnect(d *models.DisconnectClientMessage) error
}

type DefaultControl struct {
	sessions *SessionManager
}

func NewDefaultControl(sessions *SessionManager) *DefaultControl {
	return &DefaultControl{sessions: sessions}
}

func (c *DefaultControl) Connect(
	d *models.ConnectClientMessage,
	clientIP, clientExitIP string,
) (*models.SessionServerMessage, error) {
	if err := c.sessions.Authorize(&auth.AuthRequest{
		Username:   d.Username,
		Password:   d.Password,
		ClientAddr: clientIP,
	}); err != nil {
		return nil, err
	}

	session, err := c.sessions.CreateSession(d, clientIP, clientExitIP)
	if err != nil {
		return nil, err
	}

	started := false
	defer func() {
		if !started {
			c.sessions.FreeSession(session)
		}
	}()

	ex, err := c.sessions.StartSession(session, c.sessions.opts.BindAddress, d)
	if err != nil {
		return nil, err
	}

	started = true

	return c.sessions.SessionMessage(session, ex)
}

func (c *DefaultControl) Rekey(
	d *models.RekeyClientMessage,
	clientIP string,
) (*models.SessionServerMessage, error) {
	session, err := c.sessions.Session(d.SessionID, d.Username, d.ControlKey)
	if err != nil {
		return nil, err
	}

	if err = c.sessions.Authorize(&auth.AuthRequest{
		Username:   d.Username,
		Password:   d.Password,
		ClientAddr: clientIP,
	}); err != nil {
		return nil, err
	}

	ex, err := c.sessions.RekeySession(session, d, clientIP)
	if err != nil {
		return nil, err
	}

	return c.sessions.SessionMessage(session, ex)
}

func (c *DefaultControl) Disconnect(d *models.DisconnectClientMessage) error {
	session, err := c.sessions.Session(d.SessionID, d.Username, d.ControlKey)
	if err != nil {
		log.Error(err.Error())

		return ErrUnauthorized
	}

	c.sessions.DeleteSession(session, d.Username)

	return nil
}
