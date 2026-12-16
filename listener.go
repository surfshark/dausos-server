// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"errors"
)

var (
	ErrUnauthorized               = errors.New("user unauthorized")
	ErrNotFound                   = errors.New("resource not found")
	ErrSessionLimit               = errors.New("session limit reached")
	ErrRekeyTooSoon               = errors.New("rekey too soon after the last one")
	ErrUnsupportedProtocolVersion = errors.New("unsupported protocol version")
)

// Listener wires Control to the transports passed to NewListener.
type Listener struct {
	control    Control
	transports []Transport
}

func NewListener(control Control, transports []Transport) (*Listener, error) {
	if control == nil {
		return nil, errors.New("control is required")
	}

	if len(transports) == 0 {
		return nil, errors.New("no transports")
	}

	return &Listener{control: control, transports: transports}, nil
}

func (l *Listener) Start() error {
	errc := make(chan error, len(l.transports))
	for _, t := range l.transports {
		go func(t Transport) {
			errc <- t.Serve(l.control)
		}(t)
	}

	return <-errc
}
