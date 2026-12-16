// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package auth

type AuthRequest struct {
	Username     string
	Password     string
	InternalAddr string
	ClientAddr   string
	CalledIP     string
}

type SessionRequest struct {
	Username   string
	ExtAddr    string
	SessionID  string
	InternalIP string
	ExitIP     string
}

type Authorization interface {
	Authorize(*AuthRequest) (bool, error)
	SessionStarted(*SessionRequest) error
	SessionStopped(*SessionRequest) error
	SessionHeartbeat(*SessionRequest) error
}
