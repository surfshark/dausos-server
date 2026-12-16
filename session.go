// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/surfshark/dausos-core"
	"github.com/surfshark/dausos-core/utils"
	"github.com/surfshark/dausos-crypto/encryption"

	serverutils "github.com/surfshark/dausos-server/utils"
)

const (
	defaultStreams     = 1
	defaultRwc         = 1
	defaultWwc         = 1
	defaultReaderCount = 4
)

// minRekeyGap is the least time between two rekeys of one session.
const minRekeyGap = 1 * time.Second

// sessionLimits are the upper bounds on what a client may request for its session.
type sessionLimits struct {
	streams, rwc, wwc, tunRc, udpRc int
}

type Session struct {
	usernameHash    [sha256.Size]byte
	controlKey      []byte
	ports           []uint32
	ident           uint32
	address         string
	internalAddress string
	clientIP        string
	clientExitIP    string
	sessionID       string
	streams         int
	mtu             int
	rwc             int
	wwc             int
	tunRc           int
	udpRc           int
	algorithm       encryption.Algorithm
	protocolVersion int
	device          core.Device
	expires         time.Time
	rekeyed         time.Time
	freed           sync.Once
}

func (p *Session) StartNewDevice(listenAddress, ifName string, secret []byte) error {
	device, err := core.NewServerDevice(
		&core.DeviceTUNConfig{
			Count:       p.streams,
			TunHandle:   core.NewTunHandle(fmt.Sprintf("sun%d", p.ident), 0),
			MTU:         p.mtu,
			AddrCIDR:    p.internalAddress,
			ReadCSize:   4096,
			ReaderCount: p.tunRc,
		},
		&core.ServerConnConfig{
			ListenAddr:     listenAddress,
			BindIfName:     ifName,
			Ports:          p.ports,
			ClientAddrCIDR: p.address,
			ReadCSize:      4096,
			ReaderCount:    p.udpRc,
		},
		&core.DeviceEncryptionConfig{
			Algorithm:               p.algorithm,
			Secret:                  secret,
			EncryptTransporterCount: p.rwc,
		},
	)
	if err != nil {
		return err
	}

	if err = device.Start(); err != nil {
		_ = device.Stop()

		return err
	}

	p.device = device

	return nil
}

func NewSession(
	username, clientIP, clientExitIP string,
	expirationTime int,
	algorithm encryption.Algorithm,
	protocolVersion int,
) (*Session, error) {
	session := &Session{
		usernameHash:    sha256.Sum256([]byte(username)),
		clientIP:        clientIP,
		clientExitIP:    clientExitIP,
		expires:         time.Now().Add(time.Duration(expirationTime) * time.Second),
		algorithm:       algorithm,
		protocolVersion: protocolVersion,
	}

	id, err := session.generateSessionID()
	if err != nil {
		return nil, err
	}

	session.sessionID = id

	return session, nil
}

func (p *Session) VerifyUsername(username string) bool {
	hash := sha256.Sum256([]byte(username))

	return subtle.ConstantTimeCompare(hash[:], p.usernameHash[:]) == 1
}

func (p *Session) VerifyControlKey(controlKey []byte) bool {
	return len(p.controlKey) != 0 && subtle.ConstantTimeCompare(controlKey, p.controlKey) == 1
}

func (p *Session) Address() string {
	return p.address
}

func (p *Session) ClientIP() string {
	return p.clientIP
}

func (p *Session) ClientExitIP() string {
	return p.clientExitIP
}

func (p *Session) Rekey(secret []byte, clientIP string, expirationTime int) error {
	p.clientIP = clientIP

	if err := p.device.UpdateEncryption(&core.DeviceEncryptionConfig{
		Algorithm: p.algorithm,
		Secret:    secret,
	}); err != nil {
		return err
	}

	now := time.Now()
	p.rekeyed = now
	p.expires = now.Add(time.Duration(expirationTime) * time.Second)

	return nil
}

func (p *Session) SetAddresses(internalSubnet *net.IPNet) error {
	// Idents start at 1 and the /31s at 0.
	address, err := serverutils.CalculateUserCIDR(internalSubnet, p.ident-1)
	if err != nil {
		return err
	}

	p.address = address

	internalAddress, err := serverutils.IncrementLastOctetCIDR(p.address)
	if err != nil {
		return err
	}

	p.internalAddress = internalAddress

	return nil
}

func (p *Session) Close() {
	_ = p.device.Stop()
}

func (p *Session) setData(streams, mtu, rwc, wwc, tunRc, udpRc int, limits sessionLimits) {
	p.mtu = core.MaxTunnelMTU(utils.MaxMTU, p.algorithm)
	if mtu > 0 {
		p.mtu = min(max(mtu, utils.MinMTU), p.mtu)
	}

	p.streams = p.boundedCount(streams, defaultStreams, limits.streams)
	p.rwc = p.boundedCount(rwc, defaultRwc, limits.rwc)
	p.wwc = p.boundedCount(wwc, defaultWwc, limits.wwc)
	p.tunRc = p.boundedCount(tunRc, defaultReaderCount, limits.tunRc)
	p.udpRc = p.boundedCount(udpRc, defaultReaderCount, limits.udpRc)
}

func (p *Session) generateSessionID() (string, error) {
	key := make([]byte, 256)

	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", err
	}

	temp := make([]byte, 0)
	temp = append(temp, key...)

	hash := sha3.SumSHAKE256(temp, sha256.Size)

	return hex.EncodeToString(hash), nil
}

// boundedCount returns the count to use for a client's request: the default
// when the client asked for none, and never more than the limit.
func (p *Session) boundedCount(requested, defaultCount, limit int) int {
	if requested <= 0 {
		requested = defaultCount
	}

	return min(requested, limit)
}
