// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

const (
	minSessionExpirationTimeInSeconds = 60
	maxSessionExpirationTimeInSeconds = 60 * 60
	minSessionGraceTimeInSeconds      = 60
	maxSessionGraceTimeInSeconds      = 30 * 60
	maxMultistream                    = 16
	maxHTTPTimeoutInSeconds           = 60
)

type Options struct {
	BindAddress     string
	InterfaceName   string
	SharedAEADLabel string
	ServerExitIP    string

	SessionExpirationTimeInSeconds int
	SessionGraceTimeInSeconds      int
	CleanupTickerTimeInSeconds     int
	SessionLimit                   int

	MaxMultistream           int
	MaxEncryptTransportCount int
	MaxDecryptTransportCount int
	MaxTUNReaderCount        int
	MaxUDPReaderCount        int

	PrivateKeyBytes       []byte
	LeafCertBytes         []byte
	IntermediateCertBytes []byte

	ReadHeaderTimeout   int
	ReadTimeout         int
	WriteTimeout        int
	RequestsPerMinute   int
	RequestBurst        int
	HandshakesPerMinute int
	HandshakeBurst      int

	MinProtocolVersion int
}

func (o *Options) Valid() error {
	if _, err := netip.ParseAddr(o.BindAddress); err != nil {
		return fmt.Errorf("bind address %q must be an IP address", o.BindAddress)
	}

	if o.ServerExitIP != "" {
		if _, err := netip.ParseAddr(o.ServerExitIP); err != nil {
			return fmt.Errorf("server exit IP %q must be an IP address", o.ServerExitIP)
		}
	}

	if o.InterfaceName != "" {
		if _, err := net.InterfaceByName(o.InterfaceName); err != nil {
			return fmt.Errorf("interface %q: %w", o.InterfaceName, err)
		}
	}

	if o.SharedAEADLabel == "" {
		return errors.New("shared AEAD label is required")
	}

	if o.SessionExpirationTimeInSeconds < minSessionExpirationTimeInSeconds ||
		o.SessionExpirationTimeInSeconds > maxSessionExpirationTimeInSeconds {
		return fmt.Errorf(
			"session expiration time must be between %d and %d seconds",
			minSessionExpirationTimeInSeconds, maxSessionExpirationTimeInSeconds,
		)
	}

	if o.SessionGraceTimeInSeconds < minSessionGraceTimeInSeconds ||
		o.SessionGraceTimeInSeconds > maxSessionGraceTimeInSeconds {
		return fmt.Errorf(
			"session grace time must be between %d and %d seconds",
			minSessionGraceTimeInSeconds, maxSessionGraceTimeInSeconds,
		)
	}

	if o.CleanupTickerTimeInSeconds < 1 {
		return errors.New("cleanup ticker time must be at least 1 second")
	}

	if o.SessionLimit < 1 {
		return errors.New("session limit must be at least 1")
	}

	if o.MaxMultistream < 1 || o.MaxMultistream > maxMultistream {
		return fmt.Errorf("max multistream must be between 1 and %d", maxMultistream)
	}

	if o.MaxEncryptTransportCount < 1 || o.MaxDecryptTransportCount < 1 {
		return errors.New("max encrypt and decrypt transport counts must be at least 1")
	}

	if o.MaxTUNReaderCount < 1 || o.MaxUDPReaderCount < 1 {
		return errors.New("max TUN and UDP reader counts must be at least 1")
	}

	if o.ReadHeaderTimeout < 1 || o.ReadHeaderTimeout > maxHTTPTimeoutInSeconds {
		return fmt.Errorf("read header timeout must be between 1 and %d seconds", maxHTTPTimeoutInSeconds)
	}

	if o.ReadTimeout < 1 || o.ReadTimeout > maxHTTPTimeoutInSeconds {
		return fmt.Errorf("read timeout must be between 1 and %d seconds", maxHTTPTimeoutInSeconds)
	}

	if o.WriteTimeout < 1 || o.WriteTimeout > maxHTTPTimeoutInSeconds {
		return fmt.Errorf("write timeout must be between 1 and %d seconds", maxHTTPTimeoutInSeconds)
	}

	if o.RequestsPerMinute < 1 || o.RequestBurst < 1 {
		return errors.New("requests per minute and request burst must be at least 1")
	}

	if o.HandshakesPerMinute < 1 || o.HandshakeBurst < 1 {
		return errors.New("handshakes per minute and handshake burst must be at least 1")
	}

	if o.MinProtocolVersion < ProtocolVersion0 || o.MinProtocolVersion > ProtocolVersionLatest {
		return fmt.Errorf(
			"min protocol version must be between %d and %d",
			ProtocolVersion0, ProtocolVersionLatest,
		)
	}

	return nil
}
