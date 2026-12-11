// Overlay onto transport/sudoku/obfs/httpmask/mahoro_authority_capture_test.go
// in the pinned Mihomo checkout. Use go test -vet=off -overlay <overlay>
// ./transport/sudoku/obfs/httpmask -run '^TestMahoroHTTPMaskAuthority' -v.
package httpmask

import (
	"bufio"
	"context"
	"crypto/sha1"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	stdhttp "net/http"
	"testing"
	"time"
)

type mahoroAuthorityEvent struct {
	address  string
	wireHost string
	sni      string
	tls      bool
	failure  string
}

func TestMahoroHTTPMaskAuthorityCapture(t *testing.T) {
	cases := []struct {
		name, addr, override string
		tls                  bool
	}{
		{"ascii-host", "127.0.0.2:18443", "Cover.Fixture.test:80", false},
		{"uppercase-host", "127.0.0.2:18443", "LOCALHOST:0180", false},
		{"idna-host", "127.0.0.2:18443", "Bücher.Fixture.test:80", false},
		{"idna-physical", "Bücher.Fixture.test:18443", "", false},
		{"idna-tls", "127.0.0.2:18443", "Bücher.Fixture.test:443", true},
		{"idna-strict-tls", "127.0.0.2:18443", "xn--bcher-kva.fixture.test:443", true},
		{"zone-host", "127.0.0.2:18443", "[fe80::1%fixture]:80", false},
		{"zone-tls", "127.0.0.2:18443", "[fe80::1%fixture]:443", true},
		{"zone-physical", "[fe80::1%fixture]:18443", "", false},
		{"ipv6-bare", "127.0.0.2:18443", "2001:db8::5", false},
		{"ipv6-bracket", "127.0.0.2:18443", "[2001:db8::5]", false},
		{"ipv6-port", "127.0.0.2:18443", "[2001:db8::5]:80", false},
		{"idna-separator", "127.0.0.2:18443", "bücher。fixture.test:", false},
		{"port-plus", "127.0.0.2:18443", "foo.fixture.test:+80", false},
		{"host-empty", "127.0.0.2:18443", ":80", false},
		{"invalid-whitespace", "127.0.0.2:18443", "foo bar:80", false},
	}
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "REQUEST_METHOD", "ALL_PROXY", "all_proxy"} {
		t.Setenv(key, "")
	}
	for _, mode := range []TunnelMode{TunnelModeStream, TunnelModePoll, TunnelModeWS} {
		for _, tc := range cases {
			events := make(chan mahoroAuthorityEvent, 4)
			opts := TunnelDialOptions{
				Mode: string(mode), TLSEnabled: tc.tls, HostOverride: tc.override, PathRoot: "authority",
				DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
					client, server := net.Pipe()
					go func() {
						defer server.Close()
						_ = server.SetDeadline(time.Now().Add(time.Second))
						event := mahoroAuthorityEvent{address: address, tls: tc.tls}
						defer func() { events <- event }()
						if tc.tls {
							tlsConn := stdtls.Server(server, &stdtls.Config{
								GetConfigForClient: func(chi *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
									event.sni = chi.ServerName
									return nil, errors.New("stop after ClientHello")
								},
							})
							_ = tlsConn.Handshake()
							return
						}
						request, err := stdhttp.ReadRequest(bufio.NewReader(server))
						if err != nil {
							event.failure = err.Error()
							return
						}
						event.wireHost = request.Host
						if mode == TunnelModeWS {
							key := request.Header.Get("Sec-WebSocket-Key")
							accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
							fmt.Fprintf(server, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
						} else {
							body := "token=fixture\ncap=upload-seq"
							fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
						}
					}()
					return client, nil
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			var err error
			if mode == TunnelModeWS {
				var conn net.Conn
				conn, err = dialWS(ctx, tc.addr, opts)
				if conn != nil {
					conn.Close()
				}
			} else {
				var auth *sessionDialInfo
				auth, err = dialSession(ctx, tc.addr, opts, mode)
				if auth != nil {
					auth.owner.close()
				}
			}
			cancel()
			key := tc.name
			expected := map[string]mahoroAuthorityEvent{
				"ascii-host":      {address: "127.0.0.2:80", wireHost: "Cover.Fixture.test"},
				"uppercase-host":  {address: "127.0.0.2:0180", wireHost: "LOCALHOST:0180"},
				"idna-host":       {address: "xn--bcher-kva.fixture.test:80", wireHost: "xn--Bcher-kva.Fixture.test"},
				"idna-physical":   {address: "xn--bcher-kva.fixture.test:18443", wireHost: "xn--Bcher-kva.Fixture.test:18443"},
				"idna-tls":        {address: "xn--bcher-kva.fixture.test:443", sni: "Bücher.Fixture.test", tls: true},
				"idna-strict-tls": {address: "127.0.0.2:443", sni: "xn--bcher-kva.fixture.test", tls: true},
				"zone-host":       {address: "127.0.0.2:80", wireHost: "[fe80::1]"},
				"zone-tls":        {address: "127.0.0.2:443", tls: true},
				"zone-physical":   {address: "[fe80::1%fixture]:18443", wireHost: "[fe80::1]:18443"},
				"ipv6-bare":       {address: "127.0.0.2:18443", wireHost: "[2001:db8::5]:18443"},
				"ipv6-port":       {address: "127.0.0.2:80", wireHost: "[2001:db8::5]"},
				"idna-separator":  {address: "xn--bcher-kva.fixture.test:18443", wireHost: "xn--bcherfixture-dlb0569n.test:18443"},
			}[key]
			if mode == TunnelModeWS {
				switch key {
				case "idna-host":
					expected.address = "127.0.0.2:80"
					expected.wireHost = "Bücher.Fixture.test"
				case "idna-physical":
					expected.address = "Bücher.Fixture.test:18443"
					expected.wireHost = "Bücher.Fixture.test:18443"
				case "idna-tls":
					expected.address = "127.0.0.2:443"
				case "zone-host":
					expected.wireHost = "[fe80::1%fixture]"
				case "zone-physical":
					expected.wireHost = "[fe80::1%fixture]:18443"
				case "idna-separator":
					expected.address = "127.0.0.2:18443"
					expected.wireHost = "bücher。fixture.test:18443"
				}
			}
			if expected.address != "" {
				select {
				case event := <-events:
					if event != expected || (err != nil) != tc.tls {
						t.Errorf("mode=%s case=%s captured %#v err=%v, want %#v", mode, tc.name, event, err, expected)
					}
					t.Logf("mode=%s case=%s addr=%q wire-host=%q sni=%q", mode, tc.name, event.address, event.wireHost, event.sni)
				case <-time.After(50 * time.Millisecond):
					t.Errorf("mode=%s case=%s did not dial: %v", mode, tc.name, err)
				}
			} else {
				if err == nil {
					t.Errorf("mode=%s case=%s should reject before dialing", mode, tc.name)
				}
				select {
				case event := <-events:
					t.Errorf("mode=%s case=%s unexpectedly dialed %q", mode, tc.name, event.address)
				default:
				}
			}
		}
	}
}

func TestMahoroHTTPMaskAuthorityTLSNames(t *testing.T) {
	cert := &x509.Certificate{
		DNSNames:    []string{"xn--bcher-kva.fixture.test"},
		IPAddresses: []net.IP{net.ParseIP("fe80::1")},
	}
	for _, host := range []string{"xn--bcher-kva.fixture.test", "fe80::1", "fe80::1%fixture"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Errorf("verify %q: %v", host, err)
		}
	}
	if err := cert.VerifyHostname("Bücher.Fixture.test"); err == nil {
		t.Fatal("raw UTF-8 DNS name unexpectedly matched an ASCII SAN")
	}
}
