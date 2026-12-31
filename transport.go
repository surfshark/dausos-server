// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-core/models"
	"github.com/surfshark/dausos-crypto/certificate"
	serverutils "github.com/surfshark/dausos-server/utils"
)

// Transport exposes Control over some wire protocol.
type Transport interface {
	Serve(control Control) error
}

const (
	TransportHTTPS = "https"

	maxRequestBodyBytes = 16 << 10
)

// HTTPSTransport serves Control over HTTPS.
type HTTPSTransport struct {
	opts *Options
	addr string
}

// handler serves connect, rekey, and disconnect.
type handler struct {
	opts    *Options
	control Control
	mux     *http.ServeMux
	limiter *serverutils.RateLimiter
}

func NewHTTPSTransport(opts *Options, address string) *HTTPSTransport {
	return &HTTPSTransport{opts: opts, addr: address}
}

// NewTLSConfig builds the TLS 1.3 config used by the listeners. The only
// certificate is the ML-DSA-87 chain, so the handshake cannot be
// authenticated any other way. It fails unless the leaf and the intermediate
// are both ML-DSA-87.
func NewTLSConfig(opts *Options) (*tls.Config, error) {
	key, err := certificate.ParseMLDSA87Key(opts.PrivateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}

	leaf, err := certificate.Parse(opts.LeafCertBytes)
	if err != nil {
		return nil, fmt.Errorf("leaf certificate: %w", err)
	}

	intermediate, err := certificate.Parse(opts.IntermediateCertBytes)
	if err != nil {
		return nil, fmt.Errorf("intermediate certificate: %w", err)
	}

	for _, cert := range []*x509.Certificate{leaf, intermediate} {
		if err = certificate.RequireMLDSA87(cert); err != nil {
			return nil, err
		}
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leaf.Raw, intermediate.Raw},
			PrivateKey:  key,
			Leaf:        leaf,
		}},
	}, nil
}

// NewHandler builds the HTTP handler shared by the listeners.
func NewHandler(opts *Options, control Control) (http.Handler, error) {
	limiter, err := serverutils.NewRateLimiter(opts.RequestsPerMinute, opts.RequestBurst)
	if err != nil {
		return nil, err
	}

	h := &handler{
		opts:    opts,
		control: control,
		mux:     http.NewServeMux(),
		limiter: limiter,
	}

	h.mux.HandleFunc("POST /connect", h.limited(h.connect))
	h.mux.HandleFunc("POST /rekey", h.limited(h.rekey))
	h.mux.HandleFunc("POST /disconnect", h.limited(h.disconnect))
	h.mux.HandleFunc("/check", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	return h, nil
}

func (t *HTTPSTransport) Serve(control Control) error {
	tlsConfig, err := NewTLSConfig(t.opts)
	if err != nil {
		return err
	}

	handshakes, err := serverutils.NewRateLimiter(t.opts.HandshakesPerMinute, t.opts.HandshakeBurst)
	if err != nil {
		return err
	}

	tlsConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !handshakes.Allow(hello.Conn.RemoteAddr().String(), time.Now()) {
			return nil, errors.New("handshake limit reached")
		}

		return nil, nil
	}

	h, err := NewHandler(t.opts, control)
	if err != nil {
		return err
	}

	server := newHTTPServer(t.opts, t.addr, tlsConfig, h)

	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		return err
	}
	defer ln.Close() //nolint:errcheck

	return server.ServeTLS(ln, "", "")
}

// newHTTPServer builds the HTTP/1.1-only server for the listener. net/http
// always offers "http/1.1" (ServeTLS adds it if it is missing); it comes first
// here, and opts.ALPN follows it.
func newHTTPServer(opts *Options, addr string, tlsConfig *tls.Config, h http.Handler) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)

	tlsConfig.NextProtos = append([]string{"http/1.1"}, opts.ALPN...)

	server := &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: time.Duration(opts.ReadHeaderTimeout) * time.Second,
		ReadTimeout:       time.Duration(opts.ReadTimeout) * time.Second,
		WriteTimeout:      time.Duration(opts.WriteTimeout) * time.Second,
		MaxHeaderBytes:    maxRequestBodyBytes,
		Protocols:         protocols,
		ErrorLog:          stdlog.New(hookWriter{}, "", 0),
	}

	// net/http serves HTTP/1.1 only on connections that selected
	// "http/1.1" or no protocol. It closes a connection that selected
	// another one unless TLSNextProto has a handler for it, so each extra
	// protocol gets one that serves the same API.
	if len(opts.ALPN) > 0 {
		server.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler), len(opts.ALPN))
		for _, proto := range opts.ALPN {
			server.TLSNextProto[proto] = serveHTTP1
		}
	}

	server.SetKeepAlivesEnabled(false)

	return server
}

// serveHTTP1 serves HTTP/1.1 on conn, which selected one of the extra ALPN
// protocols, with the same limits as s. It returns when conn is closed.
func serveHTTP1(s *http.Server, conn *tls.Conn, h http.Handler) {
	closed := make(chan struct{})

	one := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: s.ReadHeaderTimeout,
		ReadTimeout:       s.ReadTimeout,
		WriteTimeout:      s.WriteTimeout,
		MaxHeaderBytes:    s.MaxHeaderBytes,
		ErrorLog:          s.ErrorLog,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				close(closed)
			}
		},
	}

	one.SetKeepAlivesEnabled(false)

	_ = one.Serve(&oneConnListener{conn: tlsStateConn{conn}, addr: conn.LocalAddr(), closed: closed})
}

// tlsStateConn hides the *tls.Conn type from net/http, which would otherwise
// look up the selected ALPN protocol again and close the connection. The
// handler net/http passes to TLSNextProto still sets Request.TLS and
// Request.RemoteAddr from the TLS connection.
type tlsStateConn struct {
	*tls.Conn
}

// oneConnListener accepts conn once, then blocks until it is closed, so that
// Serve does not return while the connection is being served.
type oneConnListener struct {
	conn   net.Conn
	addr   net.Addr
	closed chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if conn := l.conn; conn != nil {
		l.conn = nil

		return conn, nil
	}

	<-l.closed

	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.addr }

// ServeHTTP caps the request body and runs the mux.
func (h *handler) ServeHTTP(wr http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(wr, r.Body, maxRequestBodyBytes)

	h.mux.ServeHTTP(wr, r)
}

func (h *handler) connect(wr http.ResponseWriter, r *http.Request) {
	defer r.Body.Close() //nolint:errcheck

	request := &models.ConnectClientMessage{}
	if err := json.NewDecoder(r.Body).Decode(request); err != nil {
		wr.WriteHeader(http.StatusBadRequest)
		return
	}

	clientIP, ok := h.clientIP(wr, r)
	if !ok {
		return
	}

	exitIP, err := h.exitIP(r)
	if err != nil {
		log.Error(err.Error())
		wr.WriteHeader(http.StatusInternalServerError)
		return
	}

	response, err := h.control.Connect(request, clientIP, exitIP)
	if err != nil {
		h.writeError(wr, err)
		return
	}

	h.encode(wr, response)
}

func (h *handler) rekey(wr http.ResponseWriter, r *http.Request) {
	defer r.Body.Close() //nolint:errcheck

	request := &models.RekeyClientMessage{}
	if err := json.NewDecoder(r.Body).Decode(request); err != nil {
		wr.WriteHeader(http.StatusBadRequest)
		return
	}

	clientIP, ok := h.clientIP(wr, r)
	if !ok {
		return
	}

	response, err := h.control.Rekey(request, clientIP)
	if err != nil {
		h.writeError(wr, err)
		return
	}

	h.encode(wr, response)
}

func (h *handler) disconnect(wr http.ResponseWriter, r *http.Request) {
	defer r.Body.Close() //nolint:errcheck

	request := &models.DisconnectClientMessage{}
	if err := json.NewDecoder(r.Body).Decode(request); err != nil {
		wr.WriteHeader(http.StatusBadRequest)
		return
	}

	if err := h.control.Disconnect(request); err != nil {
		h.writeError(wr, err)
	}
}

func (h *handler) encode(wr http.ResponseWriter, response *models.SessionServerMessage) {
	wr.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(wr).Encode(response); err != nil {
		log.Error(err.Error())
	}
}

func (h *handler) clientIP(wr http.ResponseWriter, r *http.Request) (string, bool) {
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		log.Error(err.Error())
		wr.WriteHeader(http.StatusInternalServerError)
		return "", false
	}

	return clientIP, true
}

func (h *handler) exitIP(r *http.Request) (string, error) {
	if h.opts.ServerExitIP != "" {
		return h.opts.ServerExitIP, nil
	}

	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return "", errors.New("failed to get exit ip")
	}

	host, _, err := net.SplitHostPort(addr.String())

	return host, err
}

func (h *handler) writeError(wr http.ResponseWriter, err error) {
	log.Error(err.Error())

	switch {
	case errors.Is(err, ErrUnauthorized):
		wr.WriteHeader(http.StatusUnauthorized)
	case errors.Is(err, ErrNotFound):
		wr.WriteHeader(http.StatusNotFound)
	case errors.Is(err, ErrUnsupportedProtocolVersion):
		wr.WriteHeader(http.StatusBadRequest)
	case errors.Is(err, ErrSessionLimit), errors.Is(err, ErrRekeyTooSoon):
		wr.WriteHeader(http.StatusTooManyRequests)
	default:
		wr.WriteHeader(http.StatusInternalServerError)
	}
}

// limited runs next unless the request's source is over its request limit.
func (h *handler) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(wr http.ResponseWriter, r *http.Request) {
		if !h.limiter.Allow(r.RemoteAddr, time.Now()) {
			wr.WriteHeader(http.StatusTooManyRequests)

			return
		}

		next(wr, r)
	}
}

// hookWriter sends what net/http logs on its own (TLS handshake failures,
// accept errors, panics recovered from handlers) to the configured log hook.
// Without it those lines go to stderr and never reach the hook.
type hookWriter struct{}

func (hookWriter) Write(b []byte) (int, error) {
	log.Warn(strings.TrimSpace(string(b)))

	return len(b), nil
}
