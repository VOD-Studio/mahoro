// Overlay onto transport/sudoku/obfs/httpmask/mahoro_split_oracle_test.go
// in the pinned Mihomo checkout. Run go test -vet=off -overlay <overlay>
// ./transport/sudoku/obfs/httpmask -run '^TestMahoroCaptureSplitServer$' -v.
package httpmask

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type mahoroSplitConn struct {
	net.Conn
	in  *strings.Reader
	out bytes.Buffer
}

func (m *mahoroSplitConn) Read(p []byte) (int, error)       { return m.in.Read(p) }
func (m *mahoroSplitConn) Write(p []byte) (int, error)      { return m.out.Write(p) }
func (m *mahoroSplitConn) Close() error                     { return nil }
func (m *mahoroSplitConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mahoroSplitConn) SetWriteDeadline(time.Time) error { return nil }

func TestMahoroCaptureSplitServer(t *testing.T) {
	for _, mode := range []string{"stream", "poll"} {
		for _, fallback := range []bool{false, true} {
			server := NewTunnelServer(TunnelServerOptions{
				Mode: mode, PathRoot: "mask", PassThroughOnReject: fallback, PullReadTimeout: 2 * time.Millisecond,
				EarlyHandshake: &TunnelServerEarlyHandshake{Prepare: func(data []byte) (*PreparedServerEarlyHandshake, error) {
					if !bytes.Equal(data, []byte("client")) {
						return nil, errors.New("bad early")
					}
					return &PreparedServerEarlyHandshake{ResponsePayload: []byte("early-response")}, nil
				}},
			})
			app, session := newHalfPipe()
			server.sessionAdd("known", session)
			type testcase struct {
				name, method, path, headers, body string
			}
			cases := []testcase{
				{"wrong-root", "GET", "/bad/session", "", ""},
				{"unknown-path", "GET", "/mask/upload", "", ""},
				{"method", "PUT", "/mask/session", "", ""},
				{"invalid-uri", "GET", "/mask/%XX", "", ""},
				{"authorize", "GET", "/mask/session?ed=Y2xpZW50", "", ""},
				{"authorize-absolute-uri", "GET", "http://user@example.test/mask/%73ession?ed=Y2xpZW50", "", ""},
				{"authorize-absolute-without-host", "GET", "http:/mask/session", "", ""},
				{"authorize-absolute-empty-host", "GET", "http:///mask/session", "", ""},
				{"authorize-absolute-multiple-colons", "GET", "http://proxy:test:4567/mask/session", "", ""},
				{"authorize-absolute-https-multiple-colons", "GET", "https://proxy:test:4567/mask/session", "", ""},
				{"authorize-absolute-literal-unbracketed", "GET", "http://::1/mask/session", "", ""},
				{"authorize-absolute-ipv6", "GET", "http://[fe80::1%25en0]:80/mask/session", "", ""},
				{"unknown-opaque-uri", "GET", "https:other", "", ""},
				{"unknown-absolute-fragment", "GET", "http://x/mask/session#suffix", "", ""},
				{"invalid-absolute-port", "GET", "http://host:bad/mask/session", "", ""},
				{"invalid-escaped-host", "GET", "http://%78/mask/session", "", ""},
				{"invalid-after-asterisk", "GET", "*?x", "", ""},
				{"authorize-bad-framing", "GET", "/mask/session?ed=x!", "", ""},
				{"authorize-early-refused", "GET", "/mask/session?ed=eA", "", ""},
				{"pull-no-token", "GET", "/mask/stream", "", ""},
				{"pull-unknown-token", "GET", "/mask/stream?token=unknown", "", ""},
				{"get-wrong-path", "GET", "/mask/data/sync", "", ""},
				{"post-no-token", "POST", "/mask/api/v1/upload", "Content-Length: 4\r\n", "bodytail"},
				{"post-other-path", "POST", "/mask/uploads/raw", "Content-Length: 4\r\n", "bodytail"},
				{"post-invalid-body", "POST", "/mask/data/sync", "Content-Length: bad\r\n", "bodytail"},
				{"upload-unknown-token", "POST", "/mask/api/v1/upload?token=unknown&seq=1", "Content-Length: 0\r\n", ""},
				{"upload-malformed-cl", "POST", "/mask/api/v1/upload?token=known&seq=1", "Content-Length: -1\r\n", "broken"},
				{"upload-invalid-utf8-cl", "POST", "/mask/api/v1/upload?token=known&seq=1", "Content-Length: \xff\r\n", "broken"},
				{"upload-missing-seq", "POST", "/mask/api/v1/upload?token=known", "Content-Length: 4\r\n", "data"},
				{"upload-invalid-seq", "POST", "/mask/api/v1/upload?token=known&seq=%2B1", "Content-Length: 4\r\n", "data"},
				{"upload-malformed-body", "POST", "/mask/api/v1/upload?token=known&seq=1", "Transfer-Encoding: chunked\r\n", "BADCHUNK\r\n"},
				{"upload-seq-gap", "POST", "/mask/api/v1/upload?token=known&seq=2", "Content-Length: 0\r\n", ""},
				{"upload-seq", "POST", "/mask/api/v1/upload?token=known&seq=1", "Content-Length: 0\r\n", ""},
				{"upload-seq-repeat", "POST", "/mask/api/v1/upload?token=known&seq=1", "Content-Length: 0\r\n", ""},
				{"unknown-close", "POST", "/mask/api/v1/upload?token=unknown&close=1", "Content-Length: bad\r\n", "raw body"},
				{"unknown-fin", "POST", "/mask/api/v1/upload?token=unknown&fin=1", "Content-Length: bad\r\n", "raw body"},
				{"idle-pull", "GET", "/mask/stream?token=known", "", ""},
			}
			if mode == "stream" {
				cases = append(cases, testcase{"upload-too-large", "POST", "/mask/api/v1/upload?token=known&seq=2", "Content-Length: 1048577\r\n", strings.Repeat("x", 1048577)})
			}
			for _, tc := range cases {
				wire := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: example.test\r\nX-Sudoku-Tunnel: %s\r\n%s\r\n%s", tc.method, tc.path, mode, tc.headers, tc.body)
				mem := &mahoroSplitConn{in: strings.NewReader(wire)}
				res, stream, err := server.HandleConn(mem)
				var transcript = mem.out.String()
				var exact, rejected bool
				var uploaded []byte
				if res == HandlePassThrough {
					uploaded, _ = io.ReadAll(stream)
					exact = string(uploaded) == wire
					f, ok := stream.(interface{ IsHTTPMaskRejected() bool })
					rejected = ok && f.IsHTTPMaskRejected()
					uploaded = nil
				}
				if res == HandleStartTunnel {
					if strings.HasPrefix(tc.name, "authorize") {
						_ = stream.Close()
						_, response, _ := strings.Cut(transcript, "\r\n\r\n")
						token := strings.SplitN(strings.TrimPrefix(response, "token="), "\n", 2)[0]
						decoded, decodeErr := base64.RawURLEncoding.DecodeString(token)
						if decodeErr != nil || len(decoded) != 16 {
							t.Fatalf("unexpected token %q", token)
						}
						server.sessionClose(token)
						transcript = strings.Replace(transcript, token, "<16-byte token>", 1)
					} else {
						uploaded, _ = io.ReadAll(stream)
						_, _ = stream.Write([]byte("reply"))
						_ = stream.Close()
						transcript = mem.out.String()
					}
				}
				fmt.Printf("mode=%s fallback=%t case=%s result=%v rejected=%t replay=%t err=%v upload=%q response=%q\n", mode, fallback, tc.name, res, rejected, exact, err, uploaded, transcript)
			}
			_ = app.CloseWrite()
			mem := &mahoroSplitConn{in: strings.NewReader(fmt.Sprintf("GET /mask/stream?token=known HTTP/1.1\r\nHost: example.test\r\nX-Sudoku-Tunnel: %s\r\n\r\n", mode))}
			res, _, err := server.HandleConn(mem)
			fmt.Printf("mode=%s fallback=%t case=eof-pull result=%v err=%v response=%q\n", mode, fallback, res, err, mem.out.String())
			_ = app.Close()
			server.sessionClose("known")
		}
	}
}
