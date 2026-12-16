// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

// Protocol versions this server speaks, oldest first. The server uses the
// version the client sends on /connect, capped at ProtocolVersionLatest, and
// answers with it; a client that sends none sends 0. A version older than
// Options.MinProtocolVersion is rejected. Add a new version above
// protocolVersionCount.
const (
	ProtocolVersion0 = iota
	ProtocolVersion1

	protocolVersionCount // keep last
)

// ProtocolVersionLatest is the newest version this server speaks.
const ProtocolVersionLatest = protocolVersionCount - 1

// negotiateProtocolVersion returns the version to use for the one the client
// sent: a version newer than this server speaks is answered with
// ProtocolVersionLatest, and the client then uses that; anything below
// minVersion is an error. minVersion is Options.MinProtocolVersion, which
// Options.Valid keeps between ProtocolVersion0 and ProtocolVersionLatest.
func negotiateProtocolVersion(version, minVersion int) (int, error) {
	if version < minVersion {
		return 0, ErrUnsupportedProtocolVersion
	}

	return min(version, ProtocolVersionLatest), nil
}
