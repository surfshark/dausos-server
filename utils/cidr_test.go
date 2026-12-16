// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package utils

import (
	"net"
	"testing"
)

func mustSubnet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()

	_, subnet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse %s: %v", cidr, err)
	}

	return subnet
}

func TestCalculateUserCIDR(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		subnet string
		n      uint32
		want   string // "" means an error
	}{
		{"10.8.0.0/16", 0, "10.8.0.2/31"},
		{"10.8.0.0/16", 1, "10.8.0.4/31"},
		{"10.8.0.0/16", 126, "10.8.0.254/31"},
		{"10.8.0.0/16", 127, "10.8.1.0/31"},
		{"10.8.0.0/16", 32766, "10.8.255.254/31"},
		{"10.8.0.0/16", 32767, ""},
		{"10.8.0.0/24", 126, "10.8.0.254/31"},
		{"10.8.0.0/24", 127, ""},
		{"10.8.0.0/30", 0, "10.8.0.2/31"},
		{"10.8.0.0/30", 1, ""},
		{"10.8.0.0/31", 0, ""},
	} {
		got, err := CalculateUserCIDR(mustSubnet(t, tc.subnet), tc.n)

		if tc.want == "" {
			if err == nil {
				t.Errorf("CalculateUserCIDR(%s, %d) = %s, want an error", tc.subnet, tc.n, got)
			}

			continue
		}

		if err != nil || got != tc.want {
			t.Errorf("CalculateUserCIDR(%s, %d) = %q, %v; want %q", tc.subnet, tc.n, got, err, tc.want)
		}
	}
}

// UserCIDRCount is the first n CalculateUserCIDR refuses.
func TestUserCIDRCount(t *testing.T) {
	t.Parallel()

	for _, cidr := range []string{"10.8.0.0/16", "10.8.0.0/22", "10.8.0.0/24", "10.8.0.0/28", "10.8.0.0/30", "10.8.0.0/31", "10.8.0.0/32"} {
		subnet := mustSubnet(t, cidr)
		count := UserCIDRCount(subnet)

		if _, err := CalculateUserCIDR(subnet, count); err == nil {
			t.Errorf("%s: index %d accepted, count is %d", cidr, count, count)
		}

		if count == 0 {
			continue
		}

		if _, err := CalculateUserCIDR(subnet, count-1); err != nil {
			t.Errorf("%s: index %d refused, count is %d: %v", cidr, count-1, count, err)
		}
	}
}

// Each session gets a /31 of its own: the client address and, one above it,
// the server's end of the tunnel. No two sessions may share an address.
func TestSessionAddressesDoNotOverlap(t *testing.T) {
	t.Parallel()

	subnet := mustSubnet(t, "10.8.0.0/22")
	seen := make(map[string]uint32)

	for n := uint32(0); ; n++ {
		client, err := CalculateUserCIDR(subnet, n)
		if err != nil {
			if n != 511 {
				t.Fatalf("a /22 held %d sessions, want 511", n)
			}

			break
		}

		server, err := IncrementLastOctetCIDR(client)
		if err != nil {
			t.Fatalf("IncrementLastOctetCIDR(%s): %v", client, err)
		}

		for _, cidr := range []string{client, server} {
			ip, pair, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatalf("session %d: %s: %v", n, cidr, err)
			}

			if !subnet.Contains(ip) {
				t.Fatalf("session %d: %s is outside %s", n, cidr, subnet)
			}

			if other, ok := seen[ip.String()]; ok {
				t.Fatalf("sessions %d and %d share %s", other, n, ip)
			}

			seen[ip.String()] = n

			// Both ends sit in the same /31.
			clientIP, _, _ := net.ParseCIDR(client)
			if !pair.Contains(clientIP) {
				t.Fatalf("session %d: %s and %s are not one /31", n, client, server)
			}
		}
	}
}

func TestIncrementLastOctetCIDR(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		cidr string
		want string // "" means an error
	}{
		{"10.8.0.2/31", "10.8.0.3/31"},
		{"10.8.0.255/24", "10.8.1.0/24"},
		{"10.255.255.255/8", "11.0.0.0/8"},
		{"255.255.255.255/32", ""},
		{"fd00::2/127", ""},
		{"10.8.0.2", ""},
		{"", ""},
	} {
		got, err := IncrementLastOctetCIDR(tc.cidr)

		if tc.want == "" {
			if err == nil {
				t.Errorf("IncrementLastOctetCIDR(%q) = %s, want an error", tc.cidr, got)
			}

			continue
		}

		if err != nil || got != tc.want {
			t.Errorf("IncrementLastOctetCIDR(%q) = %q, %v; want %q", tc.cidr, got, err, tc.want)
		}
	}
}
