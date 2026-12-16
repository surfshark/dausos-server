// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"errors"
	"fmt"
	"sync"
)

type PortManager struct {
	PortFrom, PortTo int

	portCache        map[uint32]bool //port:is_taken
	portFrom, portTo uint32

	mux sync.Mutex
}

func (p *PortManager) Construct() error {
	if p.PortFrom < 1 || p.PortTo > 65535 || p.PortFrom > p.PortTo {
		return fmt.Errorf("invalid port range %d-%d: must be within 1-65535", p.PortFrom, p.PortTo)
	}

	p.portCache = make(map[uint32]bool)
	p.portFrom = uint32(p.PortFrom)
	p.portTo = uint32(p.PortTo)

	for i := p.portFrom; i <= p.portTo; i++ {
		p.portCache[i] = false
	}

	return nil
}

// GetNext reserves n free ports
func (p *PortManager) GetNext(n int) ([]uint32, error) {
	p.mux.Lock()
	defer p.mux.Unlock()

	values := make([]uint32, 0, n)

	for k, v := range p.portCache {
		if !v {
			values = append(values, k)

			if len(values) >= n {
				break
			}
		}
	}

	if len(values) < n {
		return nil, errors.New("not enough free ports")
	}

	for _, port := range values {
		p.portCache[port] = true
	}

	return values, nil
}

// Free makes port available in p.portCache
func (p *PortManager) Free(ports []uint32) {
	p.mux.Lock()
	defer p.mux.Unlock()

	for _, port := range ports {
		p.portCache[port] = false
	}
}
