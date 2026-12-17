// Overlay this onto transport/sudoku/obfs/httpmask/mahoro_ws_oracle_test.go
// in the pinned Mihomo checkout. Run go test -vet=off -overlay <overlay> -v
// ./transport/sudoku/obfs/httpmask -run ^TestMahoroCapture to record vectors.
package httpmask

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

type mahoroMemoryConn struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (m *mahoroMemoryConn) Read(p []byte) (int, error)      { return m.in.Read(p) }
func (m *mahoroMemoryConn) Write(p []byte) (int, error)     { return m.out.Write(p) }
func (m *mahoroMemoryConn) SetReadDeadline(time.Time) error { return nil }
func (m *mahoroMemoryConn) Close() error                    { return nil }

func TestMahoroCaptureWS(t *testing.T) {
	seed := " fixture seed \t"
	auth := newTunnelAuth(seed, 0)
	now := time.Unix(1765400000, 0)
	token := auth.token(TunnelModeWS, " get ", " /ws ", now)
	fmt.Printf("token=%s skew=(-61,%t;-60,%t;60,%t;61,%t) prefixed=%t wrongpath=%t bearer-space=%t\n", token,
		auth.verifyValue(token, TunnelModeWS, "GET", "/ws", now.Add(-61*time.Second)),
		auth.verifyValue(token, TunnelModeWS, "GET", "/ws", now.Add(-60*time.Second)),
		auth.verifyValue(token, TunnelModeWS, "GET", "/ws", now.Add(60*time.Second)),
		auth.verifyValue(token, TunnelModeWS, "GET", "/ws", now.Add(61*time.Second)),
		auth.verifyValue(" bEaReR   "+token, TunnelModeWS, "GET", "/ws", now),
		auth.verifyValue(token, TunnelModeWS, "GET", "/mask/ws", now),
		auth.verifyValue("Bearer\t"+token, TunnelModeWS, "GET", "/ws", now))
	token = auth.token(TunnelModeWS, "GET", "/ws", time.Now())
	valid := "Host: [2001:db8::1]:8443\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	bearer := "Authorization: Bearer " + token + "\r\n"
	early := base64.RawURLEncoding.EncodeToString([]byte("client setup"))
	rejectEarly := base64.RawURLEncoding.EncodeToString([]byte("reject"))
	type testCase struct {
		label, line, headers, suffix string
		fallback                     bool
	}
	tests := []testCase{
		{"raw", "", "", "raw carrier payload", true},
		{"short", "", "", "GE", true},
		{"bad-line", "", "", "GET /not-valid\r\nX: value\r\n\r\nbegan", false},
		{"plain-http", "GET /website HTTP/1.1", "Host: site.example\r\n", "body", false},
		{"wrong-mode", "GET /website HTTP/1.1", "X-Sudoku-Tunnel: future\r\n", "body", true},
		{"wrong-mode-response", "GET /website HTTP/1.1", "X-Sudoku-Tunnel: future\r\n", "", false},
		{"auth-bearer-early", "GET /mask/ws?auth=bad&ed=" + early + " HTTP/1.1", valid + bearer, "", false},
		{"auth-query", "GET /mask/ws?auth=" + token + " HTTP/1.1", valid, "", false},
		{"auth-bad-header-wins", "GET /mask/ws?auth=" + token + " HTTP/1.1", valid + "Authorization: bad\r\n", "", false},
		{"auth-first-header-wins", "GET /mask/ws HTTP/1.1", valid + bearer + "AUTHORIZATION: bad\r\n", "", false},
		{"bad-auth-replay", "GET /mask/ws HTTP/1.1", valid + "Authorization: bad\r\n", "frame-raw", true},
		{"invalid-early", "GET /mask/ws?ed=x! HTTP/1.1", valid + bearer, "", false},
		{"malformed-query-escape", "GET /mask/ws?ed=%XX&auth=" + token + " HTTP/1.1", valid, "", false},
		{"early-rejected", "GET /mask/ws?ed=" + rejectEarly + " HTTP/1.1", valid + bearer, "", false},
		{"unknown-path", "GET /mask/ws/ HTTP/1.1", valid + bearer, "", false},
		{"escaped-path", "GET /mask/%77s HTTP/1.1", valid + bearer, "", false},
		{"absolute-uri", "GET http://example.test/mask/ws HTTP/1.1", valid + bearer, "", false},
		{"malformed-uri", "GET /mask/%XX HTTP/1.1", valid + bearer, "", false},
		{"post", "POST /mask/ws HTTP/1.1", valid + bearer, "", false},
		{"no-upgrade", "GET /mask/ws HTTP/1.1", "X-Sudoku-Tunnel: ws\r\n" + bearer, "", false},
		{"ws-version", "GET /mask/ws HTTP/1.1", strings.Replace(valid, "Version: 13", "Version: 12", 1) + bearer, "", true},
		{"no-ws-version", "GET /mask/ws HTTP/1.1", strings.Replace(valid, "Sec-WebSocket-Version: 13\r\n", "", 1) + bearer, "", false},
		{"no-host", "GET /mask/ws HTTP/1.1", strings.Replace(valid, "Host: [2001:db8::1]:8443\r\n", "", 1) + bearer, "", true},
		{"nonce-invalid-but-24", "GET /mask/ws HTTP/1.1", strings.Replace(valid, "dGhlIHNhbXBsZSBub25jZQ==", "!!!!!!!!!!!!!!!!!!!!!!!!", 1) + bearer, "", false},
		{"ws-http-1.0", "GET /mask/ws HTTP/1.0", valid + bearer, "", false},
		{"ws-bad-header-line", "GET /mask/ws HTTP/1.1", valid + bearer + "unparseable\r\n", "", false},
	}
	for _, tc := range tests {
		wire := tc.suffix
		if tc.line != "" {
			wire = tc.line + "\r\n" + tc.headers + "\r\n" + tc.suffix
		}
		server := NewTunnelServer(TunnelServerOptions{Mode: "ws", PathRoot: "mask", AuthKey: seed, PassThroughOnReject: tc.fallback,
			EarlyHandshake: &TunnelServerEarlyHandshake{Prepare: func(p []byte) (*PreparedServerEarlyHandshake, error) {
				if string(p) == "reject" {
					return nil, errors.New("rejected")
				}
				if string(p) != "client setup" {
					return nil, fmt.Errorf("unexpected early setup: %q", p)
				}
				return &PreparedServerEarlyHandshake{ResponsePayload: []byte("server setup")}, nil
			}},
		})
		conn := &mahoroMemoryConn{in: bytes.NewReader([]byte(wire))}
		result, out, err := server.HandleConn(conn)
		if err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		reject := false
		replay := false
		if result == HandlePassThrough {
			if x, ok := out.(interface{ IsHTTPMaskRejected() bool }); ok {
				reject = x.IsHTTPMaskRejected()
			}
			got, e := io.ReadAll(out)
			if e != nil {
				t.Fatal(e)
			}
			replay = string(got) == wire
		}
		fmt.Printf("case=%s result=%v reject=%t replay=%t response=%q\n", tc.label, result, reject, replay, conn.out.Bytes())
	}
	var frame bytes.Buffer
	if err := ws.WriteFrame(&frame, ws.MaskFrameInPlace(ws.NewBinaryFrame([]byte("prefetched")))); err != nil {
		t.Fatal(err)
	}
	in := bytes.NewReader(append([]byte("GET /mask/ws HTTP/1.1\r\n"+valid+bearer+"\r\n"), frame.Bytes()...))
	conn := &mahoroMemoryConn{in: in}
	server := NewTunnelServer(TunnelServerOptions{Mode: "ws", PathRoot: "mask", AuthKey: seed})
	result, out, err := server.HandleConn(conn)
	if err != nil || result != HandleStartTunnel {
		t.Fatalf("prefetch handshake %v %v", result, err)
	}
	got := make([]byte, 10)
	n, err := io.ReadFull(out, got)
	fmt.Printf("server prefetch n=%d err=%v\n", n, err)
}

type mahoroWSReply struct {
	mahoroMemoryConn
	reply func(expected string) string
}

func (m *mahoroWSReply) SetDeadline(time.Time) error { return nil }

func (m *mahoroWSReply) Read(p []byte) (int, error) {
	if m.in == nil {
		req, err := stdhttp.ReadRequest(bufio.NewReader(bytes.NewReader(m.out.Bytes())))
		if err != nil {
			return 0, err
		}
		digest := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		m.in = bytes.NewReader([]byte(m.reply(base64.StdEncoding.EncodeToString(digest[:]))))
	}
	return m.in.Read(p)
}

func TestMahoroCaptureClientWS(t *testing.T) {
	valid := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"
	for _, tc := range []struct {
		label, head, tail string
		early             bool
	}{
		{"valid read-ahead", valid, "X-Sudoku-Early: c2VydmVyIHNldHVw\r\n\r\n\x82\x08response", true},
		{"early absent", valid, "\r\n", true},
		{"bad early", valid, "X-Sudoku-Early: bad!\r\n\r\n", true},
		{"unsolicited early ignored", valid, "X-Sudoku-Early: bad!\r\n\r\n", false},
		{"missing upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n", "\r\n", false},
		{"connection list", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: %s\r\n", "\r\n", false},
		{"bad accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bad\r\nX-Unused: %s\r\n", "\r\n", false},
		{"protocol", valid, "Sec-WebSocket-Protocol: unexpected\r\n\r\n", false},
		{"extensions", valid, "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n", false},
		{"malformed header", valid, "no-colon\r\n\r\n", false},
		{"bad protocol", "HTTP/1.0 101 Switching Protocols\r\nX-Unused: %s\r\n", "\r\n", false},
		{"404 by status line only", "HTTP/1.1 404 Not Found\r\nX-Unused-Body: %s", "", false},
	} {
		mem := &mahoroWSReply{reply: func(expected string) string { return fmt.Sprintf(tc.head, expected) + tc.tail }}
		var early []byte
		opts := TunnelDialOptions{
			PathRoot: "mask", AuthKey: "fixture seed",
			DialContext: func(context.Context, string, string) (net.Conn, error) { return mem, nil },
		}
		if tc.early {
			opts.EarlyHandshake = &ClientEarlyHandshake{
				RequestPayload: []byte("client setup"),
				HandleResponse: func(p []byte) error { early = p; return nil },
			}
		}
		result, err := dialWS(context.Background(), "[2001:db8::1]:8443", opts)
		var data []byte
		if result != nil {
			data, _ = io.ReadAll(result)
		}
		fmt.Printf("client case=%s error=%v early=%q data=%q\n", tc.label, err, early, data)
	}
}
