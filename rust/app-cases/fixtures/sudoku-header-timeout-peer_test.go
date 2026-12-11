// Overlay into the pinned Go transport/sudoku/obfs/httpmask package.
package httpmask

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/http/httptrace"
)

const headerOracleBudget = 90 * time.Millisecond

type headerOracleResult struct {
	response *http.Response
	err      error
}

func headerOracleServer(t *testing.T, h2 bool, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	if h2 {
		server.EnableHTTP2 = true
		if err := http2.ConfigureServer(server.Config, &http2.Server{
			MaxUploadBufferPerConnection: 65535,
			MaxUploadBufferPerStream:     65535,
		}); err != nil {
			t.Fatal(err)
		}
		server.StartTLS()
	} else {
		server.Start()
	}
	server.Client().Transport.(*http.Transport).ResponseHeaderTimeout = headerOracleBudget
	t.Cleanup(server.Close)
	return server
}

func headerOracleRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func headerOracleDo(client *http.Client, req *http.Request) <-chan headerOracleResult {
	done := make(chan headerOracleResult, 1)
	go func() {
		response, err := client.Do(req)
		done <- headerOracleResult{response, err}
	}()
	return done
}

func headerOracleStaysPending(t *testing.T, done <-chan headerOracleResult) {
	t.Helper()
	select {
	case result := <-done:
		if result.response != nil {
			_ = result.response.Body.Close()
		}
		t.Fatalf("request finished while upload was blocked: %v", result.err)
	case <-time.After(3 * headerOracleBudget):
	}
}

func headerOracleReadOK(t *testing.T, done <-chan headerOracleResult, protocol, body string) {
	t.Helper()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		defer result.response.Body.Close()
		actual, err := io.ReadAll(result.response.Body)
		if err != nil || result.response.Proto != protocol || string(actual) != body {
			t.Fatalf("response %s %q: %v", result.response.Proto, actual, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("completed upload did not receive a response")
	}
}

type headerOracleBlockedWrite struct {
	net.Conn
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (conn *headerOracleBlockedWrite) Write(p []byte) (int, error) {
	conn.once.Do(func() {
		close(conn.entered)
		<-conn.release
	})
	return conn.Conn.Write(p)
}

func TestMahoroPinnedHeaderTimeoutDoesNotCountH1WriteWait(t *testing.T) {
	server := headerOracleServer(t, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ready")
	})
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	transport := server.Client().Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &headerOracleBlockedWrite{Conn: conn, entered: entered, release: release}, nil
	}
	done := headerOracleDo(server.Client(), headerOracleRequest(t, "GET", server.URL, nil))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request socket did not attempt its write")
	}
	headerOracleStaysPending(t, done)
	unblock()
	headerOracleReadOK(t, done, "HTTP/1.1", "ready")
}

func TestMahoroPinnedHeaderTimeoutStartsAfterUpload(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, expect := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2=%v/expect=%v", h2, expect), func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(release) }) }
				payload := bytes.Repeat([]byte("split-upload"), 128*1024)
				server := headerOracleServer(t, h2, func(w http.ResponseWriter, r *http.Request) {
					close(entered)
					<-release
					body, err := io.ReadAll(r.Body)
					if err != nil || !bytes.Equal(body, payload) {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					_, _ = io.WriteString(w, "uploaded")
				})
				t.Cleanup(unblock)
				protocol := "HTTP/1.1"
				if h2 {
					protocol = "HTTP/2.0"
				}
				var upload io.Reader = bytes.NewReader(payload)
				if !h2 && !expect {
					// io.Pipe with no producer makes the H1 write loop wait
					// after flushing the streaming request headers.
					reader, writer := io.Pipe()
					t.Cleanup(func() {
						_ = reader.Close()
						_ = writer.Close()
					})
					upload = reader
					go func() {
						<-release
						_, _ = writer.Write(payload)
						_ = writer.Close()
					}()
				}
				req := headerOracleRequest(t, "POST", server.URL, upload)
				if expect {
					server.Client().Transport.(*http.Transport).ExpectContinueTimeout = 2 * time.Second
					req.Header.Set("Expect", "100-continue")
				}
				done := headerOracleDo(server.Client(), req)
				select {
				case <-entered:
				case <-time.After(time.Second):
					t.Fatal("server did not receive upload headers")
				}
				headerOracleStaysPending(t, done)
				unblock()
				headerOracleReadOK(t, done, protocol, "uploaded")
			})
		}
	}
}

func TestMahoroPinnedHeaderTimeoutClassificationAndInformational(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			server := headerOracleServer(t, h2, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusEarlyHints)
				<-r.Context().Done()
			})
			hints := make(chan int, 1)
			req := headerOracleRequest(t, "GET", server.URL, nil)
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
					hints <- code
					return nil
				},
			}))
			response, err := server.Client().Do(req)
			if response != nil {
				_ = response.Body.Close()
			}
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("expected a response-header timeout, got %v", err)
			}
			if errors.Is(err, context.DeadlineExceeded) == h2 || isRetryableHTTPTransportError(err) != h2 {
				t.Fatalf("unexpected deadline/retry classification: %T %v", err, err)
			}
			select {
			case code := <-hints:
				if code != http.StatusEarlyHints {
					t.Fatalf("1xx response %d", code)
				}
			default:
				t.Fatal("no informational response was delivered")
			}
		})
	}
}

func TestMahoroPinnedHeaderTimeoutDoesNotLimitResponseBody(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			server := headerOracleServer(t, h2, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				time.Sleep(3 * headerOracleBudget)
				_, _ = io.WriteString(w, "delayed response body")
			})
			protocol := "HTTP/1.1"
			if h2 {
				protocol = "HTTP/2.0"
			}
			done := headerOracleDo(server.Client(), headerOracleRequest(t, "GET", server.URL, nil))
			headerOracleReadOK(t, done, protocol, "delayed response body")
		})
	}
}
