// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build cgo

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-server"
	"github.com/surfshark/dausos-server/auth"
)

func main() {
	optionsPath := flag.String("options", "", "path to the options JSON file")
	authPath := flag.String("auth", "", "path to the file-auth JSON file")
	flag.Parse()

	if err := run(*optionsPath, *authPath); err != nil {
		fmt.Fprintf(os.Stderr, "dausos-server: %s\n", err)
		os.Exit(1)
	}
}

func run(optionsPath, authPath string) error {
	if optionsPath == "" || authPath == "" {
		return fmt.Errorf("usage: dausos-server -options options.json -auth auth.json")
	}

	setupLog()

	cfg, err := readConfig(optionsPath)
	if err != nil {
		return err
	}

	opts, err := loadOptions(cfg)
	if err != nil {
		return err
	}

	ports := &server.PortManager{PortFrom: cfg.PortFrom, PortTo: cfg.PortTo}
	if err = ports.Construct(); err != nil {
		return err
	}

	addresses := &server.AddressManager{Subnet: cfg.InternalSubnet}
	if err = addresses.Construct(); err != nil {
		return err
	}

	authorization, err := auth.NewFileAuthorization(authPath)
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}

	session, err := server.NewSessionManager(opts, ports, addresses, authorization)
	if err != nil {
		return err
	}

	listener, err := server.NewListener(server.NewDefaultControl(session), []server.Transport{server.NewHTTPSTransport(opts, cfg.Listen)})
	if err != nil {
		return err
	}

	return listener.Start()
}

type fileOptions struct {
	BindAddress     string `json:"bind_address"`
	InterfaceName   string `json:"interface_name"`
	InternalSubnet  string `json:"internal_subnet"`
	SharedAEADLabel string `json:"shared_aead_label"`
	ServerExitIP    string `json:"server_exit_ip"`

	SessionExpirationTimeInSeconds int `json:"peer_expiration_time_in_seconds"`
	SessionGraceTimeInSeconds      int `json:"peer_grace_time_in_seconds"`
	CleanupTickerTimeInSeconds     int `json:"cleanup_ticker_time_in_seconds"`
	SessionLimit                   int `json:"session_limit"`
	MaxMultistream                 int `json:"max_multistream"`

	MaxEncryptTransportCount int `json:"max_encrypt_transport_count"`
	MaxDecryptTransportCount int `json:"max_decrypt_transport_count"`
	MaxTUNReaderCount        int `json:"max_tun_reader_count"`
	MaxUDPReaderCount        int `json:"max_udp_reader_count"`

	PrivateKeyFile       string `json:"private_key_file"`
	LeafCertFile         string `json:"leaf_cert_file"`
	IntermediateCertFile string `json:"intermediate_cert_file"`

	ReadHeaderTimeout int `json:"read_header_timeout"`
	ReadTimeout       int `json:"read_timeout"`
	WriteTimeout      int `json:"write_timeout"`

	RequestsPerMinute   int `json:"requests_per_minute"`
	RequestBurst        int `json:"request_burst"`
	HandshakesPerMinute int `json:"handshakes_per_minute"`
	HandshakeBurst      int `json:"handshake_burst"`

	ALPN []string `json:"alpn"`

	Listen   string `json:"listen"`
	PortFrom int    `json:"port_from"`
	PortTo   int    `json:"port_to"`

	MinProtocolVersion int `json:"min_protocol_version"`
}

func readConfig(path string) (*fileOptions, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("options: %w", err)
	}

	cfg := &fileOptions{}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()

	if err = dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("options: %w", err)
	}

	return cfg, nil
}

func loadOptions(cfg *fileOptions) (*server.Options, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}

	opts := &server.Options{
		BindAddress:                    cfg.BindAddress,
		InterfaceName:                  cfg.InterfaceName,
		SharedAEADLabel:                cfg.SharedAEADLabel,
		ServerExitIP:                   cfg.ServerExitIP,
		SessionExpirationTimeInSeconds: cfg.SessionExpirationTimeInSeconds,
		SessionGraceTimeInSeconds:      cfg.SessionGraceTimeInSeconds,
		CleanupTickerTimeInSeconds:     cfg.CleanupTickerTimeInSeconds,
		SessionLimit:                   cfg.SessionLimit,
		MaxMultistream:                 cfg.MaxMultistream,
		MaxEncryptTransportCount:       cfg.MaxEncryptTransportCount,
		MaxDecryptTransportCount:       cfg.MaxDecryptTransportCount,
		MaxTUNReaderCount:              cfg.MaxTUNReaderCount,
		MaxUDPReaderCount:              cfg.MaxUDPReaderCount,
		MinProtocolVersion:             cfg.MinProtocolVersion,
		ReadHeaderTimeout:              cfg.ReadHeaderTimeout,
		ReadTimeout:                    cfg.ReadTimeout,
		WriteTimeout:                   cfg.WriteTimeout,
		RequestsPerMinute:              cfg.RequestsPerMinute,
		RequestBurst:                   cfg.RequestBurst,
		HandshakesPerMinute:            cfg.HandshakesPerMinute,
		HandshakeBurst:                 cfg.HandshakeBurst,
		ALPN:                           cfg.ALPN,
	}

	var err error

	if opts.PrivateKeyBytes, err = os.ReadFile(cfg.PrivateKeyFile); err != nil {
		return nil, fmt.Errorf("private_key_file: %w", err)
	}

	if opts.LeafCertBytes, err = os.ReadFile(cfg.LeafCertFile); err != nil {
		return nil, fmt.Errorf("leaf_cert_file: %w", err)
	}

	if opts.IntermediateCertBytes, err = os.ReadFile(cfg.IntermediateCertFile); err != nil {
		return nil, fmt.Errorf("intermediate_cert_file: %w", err)
	}

	return opts, nil
}

func validate(cfg *fileOptions) error {
	if strings.TrimSpace(cfg.Listen) == "" {
		return fmt.Errorf("listen is required")
	}

	return nil
}

func setupLog() {
	log.SetLogHook(func(level log.Level, msg string) {
		name := "error"
		switch level {
		case log.LevelDebug:
			name = "debug"
		case log.LevelInfo:
			name = "info"
		case log.LevelWarn:
			name = "warn"
		}

		fmt.Printf("%s: %s\n", name, msg)
	})
}
