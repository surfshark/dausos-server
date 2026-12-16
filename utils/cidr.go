// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package utils

import (
	"encoding/binary"
	"fmt"
	"net"
)

func CalculateUserCIDR(ipnet *net.IPNet, n uint32) (string, error) {
	start := binary.BigEndian.Uint32(ipnet.IP)
	mask := binary.BigEndian.Uint32(ipnet.Mask)
	end := start | ^mask

	first := start + 2
	addr := first + n*2

	if addr+1 > end {
		return "", fmt.Errorf("index %d out of range for %s", n, ipnet.String())
	}

	ip := uint32ToIPv4(addr)

	return fmt.Sprintf("%s/31", ip.String()), nil
}

func UserCIDRCount(ipnet *net.IPNet) uint32 {
	hosts := ^binary.BigEndian.Uint32(ipnet.Mask)
	if hosts < 3 { // the first /31 is at offsets 2 and 3
		return 0
	}

	return (hosts - 1) / 2
}

func IncrementLastOctetCIDR(cidr string) (string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR: %w", err)
	}

	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf("only IPv4 CIDRs are supported")
	}

	next := make(net.IP, len(v4))
	copy(next, v4)

	for i := 3; i >= 0; i-- {
		if next[i] < 255 {
			next[i]++
			break
		}

		next[i] = 0

		if i == 0 {
			return "", fmt.Errorf("address overflow beyond 255.255.255.255")
		}
	}

	ones, _ := ipnet.Mask.Size()
	return fmt.Sprintf("%s/%d", next.String(), ones), nil
}

func uint32ToIPv4(u uint32) net.IP {
	var b [4]byte

	binary.BigEndian.PutUint32(b[:], u)

	return b[:]
}
