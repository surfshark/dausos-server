// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package auth

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"os"
)

// FileAuthorization is intended for debugging and testing purposes
//
// assumes the user config file is a JSON
type FileAuthorization struct {
	users map[string][sha256.Size]byte // username to SHA-256 of the password
}

// NewFileAuthorization as the name implies is used to create a
// NewFileAuthorization object.
func NewFileAuthorization(path string) (*FileAuthorization, error) {
	structure := &struct {
		Users map[string]string `json:"users"`
	}{}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	err = dec.Decode(structure)
	if err != nil {
		return nil, err
	}

	users := make(map[string][sha256.Size]byte, len(structure.Users))

	for username, password := range structure.Users {
		users[username] = sha256.Sum256([]byte(password))
	}

	return &FileAuthorization{users: users}, nil
}

// Authorize reports whether the username exists and the password matches.
func (f *FileAuthorization) Authorize(req *AuthRequest) (bool, error) {
	stored, exists := f.users[req.Username]
	given := sha256.Sum256([]byte(req.Password))
	match := subtle.ConstantTimeCompare(stored[:], given[:]) == 1

	return exists && match, nil
}

// SessionStarted Stub
func (f *FileAuthorization) SessionStarted(*SessionRequest) error {
	return nil
}

// SessionStopped Stub
func (f *FileAuthorization) SessionStopped(*SessionRequest) error {
	return nil
}

// SessionHeartbeat Stub
func (f *FileAuthorization) SessionHeartbeat(*SessionRequest) error {
	return nil
}
