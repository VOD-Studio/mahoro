package httputils_test

import (
	"context"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/common/httputils"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

func TestCloseTransportActiveRequests(t *testing.T) {
	for _, test := range []struct {
		name string
		h2   bool
	}{{"HTTP1", false}, {"HTTP2", true}} {
		t.Run(test.name, func(t *testing.T) {
			finish := make(chan struct{}, 1)
			server := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.WriteString(w, "a")
				w.(stdhttp.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-finish:
					_, _ = io.WriteString(w, "b")
				}
			}))
			server.EnableHTTP2 = test.h2
			server.StartTLS()
			defer server.Close()
			defer close(finish)

			transport := &http.Transport{
				ForceAttemptHTTP2: test.h2,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			}
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			resp, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if (resp.ProtoMajor == 2) != test.h2 {
				t.Fatalf("unexpected protocol %s", resp.Proto)
			}
			first := make([]byte, 1)
			if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "a" {
				t.Fatalf("first byte %q: %v", first, err)
			}
			httputils.CloseTransport(transport)
			if !test.h2 {
				finish <- struct{}{}
				if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "b" {
					t.Fatalf("active HTTP/1 response should survive: %q %v", first, err)
				}
				return
			}
			if _, err := resp.Body.Read(first); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("active HTTP/2 response should fail promptly, got %v", err)
			}
		})
	}
}

func TestCloseTransportActiveHTTP3(t *testing.T) {
	certServer := httptest.NewTLSServer(stdhttp.NotFoundHandler())
	defer certServer.Close()
	cert := certServer.TLS.Certificates[0]
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}),
	}
	go server.Serve(packets)
	defer server.Close()
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + packets.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 1)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "a" {
		t.Fatalf("first byte %q: %v", first, err)
	}
	httputils.CloseTransport(transport)
	if _, err := resp.Body.Read(first); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("active HTTP/3 response should fail promptly, got %v", err)
	}
}

func TestAddressesFollowTheConnection(t *testing.T) {
	type addressPair struct{ local, remote string }
	serverAddresses := make(chan addressPair, 2)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var addr httputils.NetAddr
		httputils.SetAddrFromRequest(&addr, r)
		serverAddresses <- addressPair{addr.LocalAddr().String(), addr.RemoteAddr().String()}
		_, _ = io.WriteString(w, "ok")
	})}
	go server.Serve(listener)
	defer server.Close()
	transport := &http.Transport{}
	defer httputils.CloseTransport(transport)
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	var selected addressPair
	for i := 0; i < 2; i++ {
		var addr httputils.NetAddr
		req, err := http.NewRequestWithContext(
			httputils.NewAddrContext(&addr, t.Context()), http.MethodGet, "http://"+listener.Addr().String(), nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		observed := <-serverAddresses
		if addr.LocalAddr().String() != observed.remote || addr.RemoteAddr().String() != observed.local {
			t.Fatalf("client %v %v vs server %#v", addr.LocalAddr(), addr.RemoteAddr(), observed)
		}
		if selected.local != "" && selected != observed {
			t.Fatalf("second request did not reuse the connection: %#v vs %#v", selected, observed)
		}
		selected = observed
	}
}
