package httpmask

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
)

// This is the same HTTP transport and the same proxy handshake implementation
// used by newHTTPClient in the pinned Sudoku HTTPMask source.
func sudokuproxyClient(t *testing.T, scheme string, user *url.Userinfo, script func(net.Conn) error) *http.Client {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		done <- script(conn)
	}()
	transport := &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: scheme, Host: listener.Addr().String(), User: user}),
		DisableCompression: true,
		DialContext:        (&net.Dialer{}).DialContext,
	}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		_ = listener.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy wire script did not finish")
		}
	})
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func sudokuExpectProxyBytes(conn net.Conn, expected []byte) error {
	got := make([]byte, len(expected))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, expected) {
		return fmt.Errorf("proxy request = %q, want %q", got, expected)
	}
	return nil
}

func TestMahoroSudokuProxyHTTPConnect(t *testing.T) {
	const defaultRequest = "CONNECT Cover.Fixture.test:00443 HTTP/1.1\r\n" +
		"Host: Cover.Fixture.test:00443\r\n" +
		"User-Agent: Go-http-client/1.1\r\n"
	const zoneRequest = "CONNECT [fe80::1%eth0]:443 HTTP/1.1\r\n" +
		"Host: [fe80::1]:443\r\n" +
		"User-Agent: Go-http-client/1.1\r\n"
	for _, tc := range []struct {
		name, response, err, target, request string
	}{
		{"raw basic", "HTTP/1.1 200 Tunnel ready\r\n\r\n", "", "", ""},
		{"zone", "HTTP/1.0 200\r\n\r\n", "", "https://[fe80::1%25eth0]:443/fixture", zoneRequest},
		{"continue", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "Continue", "", ""},
		{"early hints", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "Early Hints", "", ""},
		{"created", "HTTP/1.1 201 Not a tunnel\r\n\r\n", "Not a tunnel", "", ""},
		{"auth rejected", "HTTP/1.1 407 Proxy credentials rejected\r\n\r\n", "Proxy credentials rejected", "", ""},
		{"no reason", "HTTP/1.1 502\r\n\r\n", "unknown status code", "", ""},
		{"invalid framing", "HTTP/1.1 200 OK\r\nContent-Length: NaN\r\n\r\n", "bad Content-Length", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, request := tc.target, tc.request
			if target == "" {
				target, request = "https://Cover.Fixture.test:00443/fixture", defaultRequest
			}
			var user *url.Userinfo
			if tc.name == "raw basic" {
				user = url.UserPassword("u@z", "p:\xff")
				request += "Proxy-Authorization: Basic dUB6OnA6/w==\r\n"
			}
			client := sudokuproxyClient(t, "http", user, func(conn net.Conn) error {
				if err := sudokuExpectProxyBytes(conn, []byte(request+"\r\n")); err != nil {
					return err
				}
				if _, err := io.WriteString(conn, tc.response); err != nil {
					return err
				}
				if tc.err == "" {
					// A TLS ClientHello proves the first CONNECT response was accepted.
					return sudokuExpectProxyBytes(conn, []byte{0x16, 0x03})
				}
				return nil
			})
			if _, err := client.Get(target); err == nil || (tc.err != "" && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("CONNECT failure = %v, want error containing %q", err, tc.err)
			}
		})
	}
}

func TestMahoroSudokuProxySOCKSConnect(t *testing.T) {
	for _, tc := range []struct {
		name, scheme, target string
		user                 *url.Userinfo
		methods, selection   []byte
		auth, connect        []byte
	}{
		{
			name: "raw credentials and remote DNS", scheme: "socks5",
			target: "http://cover.fixture.test:443/fixture", user: url.UserPassword("u@z", "p:\xff"),
			methods: []byte{5, 2, 0, 2}, selection: []byte{5, 2},
			auth:    []byte("\x01\x03u@z\x03p:\xff"),
			connect: []byte("\x05\x01\x00\x03\x12cover.fixture.test\x01\xbb"),
		},
		{
			name: "no auth and IPv4-mapped destination", scheme: "socks5h",
			target: "http://[::ffff:192.0.2.1]:80/fixture", user: url.UserPassword("ignored", "ignored"),
			methods: []byte{5, 2, 0, 2}, selection: []byte{5, 0},
			connect: []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80},
		},
		{
			name: "no auth callback", scheme: "socks5",
			target:  "http://192.0.2.1:80/fixture",
			methods: []byte{5, 1, 0}, selection: []byte{5, 2},
			connect: []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := sudokuproxyClient(t, tc.scheme, tc.user, func(conn net.Conn) error {
				if err := sudokuExpectProxyBytes(conn, tc.methods); err != nil {
					return err
				}
				if _, err := conn.Write(tc.selection); err != nil {
					return err
				}
				if len(tc.auth) != 0 {
					if err := sudokuExpectProxyBytes(conn, tc.auth); err != nil {
						return err
					}
					if _, err := conn.Write([]byte{1, 0}); err != nil {
						return err
					}
				}
				if err := sudokuExpectProxyBytes(conn, tc.connect); err != nil {
					return err
				}
				if _, err := conn.Write([]byte("\x05\x00\x00\x03\x02\xff\x80\x12\x34")); err != nil {
					return err
				}
				origin, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return err
				}
				if origin.RequestURI != "/fixture" || origin.Header.Get("Proxy-Authorization") != "" {
					return fmt.Errorf("unexpected tunneled origin request: %v", origin)
				}
				_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				return err
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, "GET", tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "ok" {
				t.Fatalf("tunneled reply = %q, %v", body, err)
			}
		})
	}
}
