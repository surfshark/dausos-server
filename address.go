// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"

	serverutils "github.com/surfshark/dausos-server/utils"
)

// AddressManager hands out session idents. An ident picks the session's
// /31 in the internal subnet and names its TUN.
//
// It walks through the subnet and wraps around, so a freed address is not
// handed out again until the rest of the subnet has been.
//
// Idents start at 1. Ident 0 is what a session without an address has,
// so freeing it does nothing.
type AddressManager struct {
	Subnet string

	subnet      *net.IPNet
	taken       map[uint32]bool
	count, next uint32

	mux sync.Mutex
}

func (p *AddressManager) Construct() error {
	_, subnet, err := net.ParseCIDR(p.Subnet)
	if err != nil {
		return fmt.Errorf("internal subnet: %w", err)
	}

	if len(subnet.IP) != net.IPv4len {
		return fmt.Errorf("internal subnet %s: only IPv4 is supported", p.Subnet)
	}

	count := serverutils.UserCIDRCount(subnet)
	if count == 0 {
		return fmt.Errorf("internal subnet %s has no room for a session", p.Subnet)
	}

	p.subnet = subnet
	p.taken = make(map[uint32]bool)
	p.count = count
	p.next = 1 + rand.Uint32N(count)

	return nil
}

// GetNext reserves the next free ident
func (p *AddressManager) GetNext() (uint32, error) {
	p.mux.Lock()
	defer p.mux.Unlock()

	for range p.count {
		ident := p.next
		p.next = p.next%p.count + 1

		if !p.taken[ident] {
			p.taken[ident] = true

			return ident, nil
		}
	}

	return 0, errors.New("no free tunnel address")
}

// Free makes ident available again
func (p *AddressManager) Free(ident uint32) {
	p.mux.Lock()
	defer p.mux.Unlock()

	delete(p.taken, ident)
}
