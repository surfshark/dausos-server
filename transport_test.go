// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/surfshark/dausos-core/models"
)

// fakeControl is a Control that records what the handler passed to it.
type fakeControl struct {
	response *models.SessionServerMessage
	err      error

	calls      []string
	connect    *models.ConnectClientMessage
	rekey      *models.RekeyClientMessage
	disconnect *models.DisconnectClientMessage
	clientIP   string
	exitIP     string
}

func (c *fakeControl) Connect(d *models.ConnectClientMessage, clientIP, exitIP string) (*models.SessionServerMessage, error) {
	c.calls = append(c.calls, "connect")
	c.connect, c.clientIP, c.exitIP = d, clientIP, exitIP

	return c.response, c.err
}

func (c *fakeControl) Rekey(d *models.RekeyClientMessage, clientIP string) (*models.SessionServerMessage, error) {
	c.calls = append(c.calls, "rekey")
	c.rekey, c.clientIP = d, clientIP

	return c.response, c.err
}

func (c *fakeControl) Disconnect(d *models.DisconnectClientMessage) error {
	c.calls = append(c.calls, "disconnect")
	c.disconnect = d

	return c.err
}

func testSessionMessage() *models.SessionServerMessage {
	return &models.SessionServerMessage{
		ExitIP:               "203.0.113.1",
		Ports:                []uint32{7001, 7002},
		InternalAddress:      "10.8.0.2/31",
		ServerAddress:        "10.8.0.3/31",
		SessionID:            "session-1",
		CurvePublic:          []byte("curve"),
		CipherText:           []byte("ciphertext"),
		TunnelMTU:            1400,
		RekeyIntervalSeconds: 3600,
		RekeyGracePeriod:     300,
		ProtocolVersion:      ProtocolVersionLatest,
	}
}

// serve runs one request through the handler, as if it arrived from
// 198.51.100.7 on the server address 192.0.2.10.
func serve(t *testing.T, opts *Options, control Control, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()

	h, err := NewHandler(opts, control)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "198.51.100.7:40000"

	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(local)))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	return w
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return string(b)
}

func TestHandlerConnect(t *testing.T) {
	t.Parallel()

	control := &fakeControl{response: testSessionMessage()}

	request := &models.ConnectClientMessage{
		Username:            "alice",
		Password:            "alice-pass",
		CurvePublic:         []byte("client-curve"),
		KemPublic:           []byte("client-kem"),
		LinkMTU:             1400,
		EncryptionAlgorithm: 2,
		ExpectedMultistream: 2,
		ProtocolVersion:     1,
	}

	w := serve(t, testOptions(), control, http.MethodPost, "/connect", mustJSON(t, request))

	if w.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", w.Code)
	}

	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type %q, want application/json", ct)
	}

	got := control.connect
	if got == nil || got.Username != "alice" || got.Password != "alice-pass" ||
		!bytes.Equal(got.CurvePublic, request.CurvePublic) || !bytes.Equal(got.KemPublic, request.KemPublic) ||
		got.LinkMTU != 1400 || got.EncryptionAlgorithm != 2 || got.ExpectedMultistream != 2 || got.ProtocolVersion != 1 {
		t.Fatalf("control got %+v, want %+v", got, request)
	}

	if control.clientIP != "198.51.100.7" {
		t.Errorf("client ip %q, want the request's remote address", control.clientIP)
	}

	if control.exitIP != "192.0.2.10" {
		t.Errorf("exit ip %q, want the address the request arrived on", control.exitIP)
	}

	var response models.SessionServerMessage
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}

	want := testSessionMessage()
	if response.SessionID != want.SessionID || !slices.Equal(response.Ports, want.Ports) ||
		response.InternalAddress != want.InternalAddress || response.ServerAddress != want.ServerAddress ||
		!bytes.Equal(response.CurvePublic, want.CurvePublic) || !bytes.Equal(response.CipherText, want.CipherText) ||
		response.TunnelMTU != want.TunnelMTU || response.RekeyIntervalSeconds != want.RekeyIntervalSeconds ||
		response.RekeyGracePeriod != want.RekeyGracePeriod || response.ExitIP != want.ExitIP ||
		response.ProtocolVersion != want.ProtocolVersion {
		t.Fatalf("response\n got %+v\nwant %+v", response, *want)
	}
}

func TestHandlerExitIP(t *testing.T) {
	t.Parallel()

	t.Run("configured exit ip wins", func(t *testing.T) {
		t.Parallel()

		opts := testOptions()
		opts.ServerExitIP = "203.0.113.50"

		control := &fakeControl{response: testSessionMessage()}
		serve(t, opts, control, http.MethodPost, "/connect", "{}")

		if control.exitIP != "203.0.113.50" {
			t.Fatalf("exit ip %q, want the configured one", control.exitIP)
		}
	})

	t.Run("no local address", func(t *testing.T) {
		t.Parallel()

		control := &fakeControl{response: testSessionMessage()}

		h, err := NewHandler(testOptions(), control)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/connect", strings.NewReader("{}")))

		if w.Code != http.StatusInternalServerError || len(control.calls) != 0 {
			t.Fatalf("status %d with calls %v, want 500 and none", w.Code, control.calls)
		}
	})
}

func TestHandlerClientIP(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		remoteAddr string
		want       string // "" means the request is refused
	}{
		{"198.51.100.7:40000", "198.51.100.7"},
		{"[2001:db8::7]:40000", "2001:db8::7"},
		{"not-an-address", ""},
	} {
		control := &fakeControl{response: testSessionMessage()}

		h, err := NewHandler(testOptions(), control)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		// X-Forwarded-For must not be believed: the address is used for accounting.
		r := httptest.NewRequest(http.MethodPost, "/rekey", strings.NewReader("{}"))
		r.RemoteAddr = tc.remoteAddr
		r.Header.Set("X-Forwarded-For", "10.10.10.10")
		r.Header.Set("X-Real-IP", "10.10.10.10")

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		if tc.want == "" {
			if w.Code != http.StatusInternalServerError || len(control.calls) != 0 {
				t.Errorf("remote %q: status %d with calls %v, want 500 and none", tc.remoteAddr, w.Code, control.calls)
			}

			continue
		}

		if w.Code != http.StatusOK || control.clientIP != tc.want {
			t.Errorf("remote %q: status %d, client ip %q; want 200 and %q", tc.remoteAddr, w.Code, control.clientIP, tc.want)
		}
	}
}

func TestHandlerRekeyAndDisconnect(t *testing.T) {
	t.Parallel()

	t.Run("rekey", func(t *testing.T) {
		t.Parallel()

		control := &fakeControl{response: testSessionMessage()}
		request := &models.RekeyClientMessage{
			SessionID: "session-1", Username: "alice", Password: "alice-pass",
			CurvePublic: []byte("client-curve"), KemPublic: []byte("client-kem"),
		}

		w := serve(t, testOptions(), control, http.MethodPost, "/rekey", mustJSON(t, request))

		got := control.rekey
		if w.Code != http.StatusOK || got == nil || got.SessionID != "session-1" || got.Username != "alice" ||
			got.Password != "alice-pass" || !bytes.Equal(got.CurvePublic, request.CurvePublic) ||
			!bytes.Equal(got.KemPublic, request.KemPublic) || control.clientIP != "198.51.100.7" {
			t.Fatalf("status %d, control got %+v from %q", w.Code, got, control.clientIP)
		}

		var response models.SessionServerMessage
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.SessionID != "session-1" {
			t.Fatalf("response %q: %v", w.Body.String(), err)
		}
	})

	t.Run("disconnect", func(t *testing.T) {
		t.Parallel()

		control := &fakeControl{}
		request := &models.DisconnectClientMessage{SessionID: "session-1", Username: "alice", ControlKey: []byte("control-key")}

		w := serve(t, testOptions(), control, http.MethodPost, "/disconnect", mustJSON(t, request))

		got := control.disconnect
		if w.Code != http.StatusOK || got == nil || got.SessionID != request.SessionID ||
			got.Username != request.Username || !bytes.Equal(got.ControlKey, request.ControlKey) {
			t.Fatalf("status %d, control got %+v", w.Code, got)
		}

		if w.Body.Len() != 0 {
			t.Fatalf("disconnect answered with a body: %q", w.Body.String())
		}
	})
}

func TestHandlerRouting(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/check", http.StatusOK},
		{http.MethodGet, "/connect", http.StatusMethodNotAllowed},
		{http.MethodGet, "/rekey", http.StatusMethodNotAllowed},
		{http.MethodGet, "/disconnect", http.StatusMethodNotAllowed},
		{http.MethodPut, "/connect", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/disconnect", http.StatusMethodNotAllowed},
		{http.MethodPost, "/", http.StatusNotFound},
		{http.MethodPost, "/connect/extra", http.StatusNotFound},
		{http.MethodPost, "/sessions", http.StatusNotFound},
	} {
		control := &fakeControl{response: testSessionMessage()}
		w := serve(t, testOptions(), control, tc.method, tc.path, "{}")

		if w.Code != tc.want {
			t.Errorf("%s %s: status %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}

		if len(control.calls) != 0 {
			t.Errorf("%s %s reached control: %v", tc.method, tc.path, control.calls)
		}
	}
}

// A body that is not the expected JSON, or is too large, never reaches Control.
func TestHandlerBadBody(t *testing.T) {
	t.Parallel()

	oversized := mustJSON(t, &models.ConnectClientMessage{Username: "alice", Password: strings.Repeat("x", maxRequestBodyBytes)})
	largest := mustJSON(t, &models.ConnectClientMessage{Username: "alice", Password: strings.Repeat("x", maxRequestBodyBytes-1024)})

	for _, path := range []string{"/connect", "/rekey", "/disconnect"} {
		for name, body := range map[string]string{
			"empty":       "",
			"not json":    "username=alice",
			"truncated":   `{"username": "alice", "password": `,
			"wrong shape": `["alice"]`,
			"wrong type":  `{"username": 5}`,
			"oversized":   oversized,
		} {
			control := &fakeControl{response: testSessionMessage()}
			w := serve(t, testOptions(), control, http.MethodPost, path, body)

			if w.Code != http.StatusBadRequest {
				t.Errorf("%s with %s body: status %d, want 400", path, name, w.Code)
			}

			if len(control.calls) != 0 {
				t.Errorf("%s with %s body reached control", path, name)
			}
		}

		// Just under the cap is still served.
		control := &fakeControl{response: testSessionMessage()}

		if w := serve(t, testOptions(), control, http.MethodPost, path, largest); w.Code != http.StatusOK || len(control.calls) != 1 {
			t.Errorf("%s with a body under the cap: status %d, calls %v", path, w.Code, control.calls)
		}
	}
}

// Clients act on these codes, and the reason must not leak into the answer.
func TestHandlerErrorStatus(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		err  error
		want int
	}{
		{ErrUnauthorized, http.StatusUnauthorized},
		{ErrNotFound, http.StatusNotFound},
		{ErrUnsupportedProtocolVersion, http.StatusBadRequest},
		{ErrSessionLimit, http.StatusTooManyRequests},
		{ErrRekeyTooSoon, http.StatusTooManyRequests},
		{fmt.Errorf("user alice has 2 active sessions: %w", ErrSessionLimit), http.StatusTooManyRequests},
		{fmt.Errorf("lookup: %w", ErrNotFound), http.StatusNotFound},
		{errors.New("new device: tun: operation not permitted"), http.StatusInternalServerError},
	} {
		for _, path := range []string{"/connect", "/rekey", "/disconnect"} {
			control := &fakeControl{err: tc.err}
			w := serve(t, testOptions(), control, http.MethodPost, path, "{}")

			if w.Code != tc.want {
				t.Errorf("%s with error %q: status %d, want %d", path, tc.err, w.Code, tc.want)
			}

			if w.Body.Len() != 0 {
				t.Errorf("%s with error %q: answer has a body: %q", path, tc.err, w.Body.String())
			}
		}
	}
}

// requestLimitOptions returns valid options with the given request limit.
func requestLimitOptions(perMinute, burst int) *Options {
	opts := testOptions()
	opts.RequestsPerMinute = perMinute
	opts.RequestBurst = burst

	return opts
}

func TestOptionsRequestLimit(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*Options){
		"no rate":        func(o *Options) { o.RequestsPerMinute = 0 },
		"no burst":       func(o *Options) { o.RequestBurst = 0 },
		"negative rate":  func(o *Options) { o.RequestsPerMinute = -1 },
		"negative burst": func(o *Options) { o.RequestBurst = -1 },
	} {
		opts := testOptions()
		change(opts)

		if err := opts.Valid(); err == nil {
			t.Errorf("%s: options accepted, want an error", name)
		}

		if _, err := NewHandler(opts, &fakeControl{}); err == nil {
			t.Errorf("%s: handler built, want an error", name)
		}
	}

	if err := testOptions().Valid(); err != nil {
		t.Fatalf("test options rejected: %v", err)
	}
}

// The handshake limit has its own options; a bad value is rejected at startup.
// NewHandler does not build it (the gate lives in the transport), so only Valid
// catches it.
func TestOptionsHandshakeLimit(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*Options){
		"no rate":        func(o *Options) { o.HandshakesPerMinute = 0 },
		"no burst":       func(o *Options) { o.HandshakeBurst = 0 },
		"negative rate":  func(o *Options) { o.HandshakesPerMinute = -1 },
		"negative burst": func(o *Options) { o.HandshakeBurst = -1 },
	} {
		opts := testOptions()
		change(opts)

		if err := opts.Valid(); err == nil {
			t.Errorf("%s: options accepted, want an error", name)
		}
	}
}

// post sends one request through h as if it came from remoteAddr and arrived
// on the server address 192.0.2.10.
func post(h http.Handler, remoteAddr, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
	r.RemoteAddr = remoteAddr

	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(local)))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	return w
}

func TestHandlerRequestLimit(t *testing.T) {
	t.Parallel()

	// Three requests, and within this test nothing after them.
	control := &fakeControl{err: ErrUnauthorized}

	h, err := NewHandler(requestLimitOptions(1, 3), control)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// The source is the address, whatever port the client connects from.
	for _, port := range []string{"40000", "40001", "40002"} {
		if w := post(h, "198.51.100.7:"+port, "/connect"); w.Code != http.StatusUnauthorized {
			t.Fatalf("/connect from port %s: status %d, want 401 from the control", port, w.Code)
		}
	}

	w := post(h, "198.51.100.7:40003", "/connect")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("/connect over the limit: status %d, want 429", w.Code)
	}

	// The refusal gives nothing away about the limit.
	if len(w.Header()) != 0 || w.Body.Len() != 0 {
		t.Fatalf("/connect over the limit: answered with headers %v and %d body bytes, want neither", w.Header(), w.Body.Len())
	}

	if len(control.calls) != 3 {
		t.Fatalf("control called %d times, want 3: a refused request must not reach it", len(control.calls))
	}

	// /rekey and /disconnect share the same per-source limit, so a source over
	// it is refused on them too, before the control is asked.
	for _, path := range []string{"/rekey", "/disconnect"} {
		if w := post(h, "198.51.100.7:40004", path); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s from a limited source: status %d, want 429", path, w.Code)
		}
	}

	if len(control.calls) != 3 {
		t.Fatalf("control called %d times after the refused rekey and disconnect, want 3", len(control.calls))
	}

	// /check is not limited.
	r := httptest.NewRequest(http.MethodGet, "/check", nil)
	r.RemoteAddr = "198.51.100.7:40005"

	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("/check from a limited source: status %d, want 200", w.Code)
	}

	// The three endpoints share one count: a burst of one spent on /rekey
	// leaves the source over its limit on /connect and /disconnect too.
	other, err := NewHandler(requestLimitOptions(1, 1), control)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	if w := post(other, "198.51.100.9:40000", "/rekey"); w.Code != http.StatusUnauthorized {
		t.Fatalf("first /rekey: status %d, want 401 from the control", w.Code)
	}

	for _, path := range []string{"/connect", "/disconnect"} {
		if w := post(other, "198.51.100.9:40000", path); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s after the burst was spent on /rekey: status %d, want 429", path, w.Code)
		}
	}

	// Another source is not affected.
	if w := post(h, "198.51.100.8:40000", "/connect"); w.Code != http.StatusUnauthorized {
		t.Fatalf("another source: status %d, want 401 from the control", w.Code)
	}

	if w := post(h, "[2001:db8::1]:40000", "/connect"); w.Code != http.StatusUnauthorized {
		t.Fatalf("an IPv6 source: status %d, want 401 from the control", w.Code)
	}
}

// The limit counts requests, so it must hold when one connection carries
// them all with keep-alive.
func TestHandlerRequestLimitOnOneConnection(t *testing.T) {
	t.Parallel()

	control := &fakeControl{err: ErrUnauthorized}

	h, err := NewHandler(requestLimitOptions(1, 3), control)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	server := httptest.NewTLSServer(h)
	t.Cleanup(server.Close)

	statuses := map[int]int{}

	for range 10 {
		resp, err := server.Client().Post(server.URL+"/connect", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("request: %v", err)
		}

		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close() //nolint:errcheck

		statuses[resp.StatusCode]++
	}

	if statuses[http.StatusUnauthorized] != 3 || statuses[http.StatusTooManyRequests] != 7 {
		t.Fatalf("statuses %v, want three 401 and seven 429", statuses)
	}

	if len(control.calls) != 3 {
		t.Fatalf("control called %d times, want 3", len(control.calls))
	}
}
