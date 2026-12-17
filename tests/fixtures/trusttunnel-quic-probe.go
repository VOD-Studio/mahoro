// Checks TrustTunnel HTTP/3 status responses and the listener's idle timer.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"time"

	"github.com/metacubex/http"
	quic "github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

func main() {
	if len(os.Args) != 5 && (len(os.Args) != 6 || os.Args[5] != "--statuses-only") {
		fmt.Fprintln(os.Stderr, "usage: trusttunnel-quic-probe endpoint sni certificate echo-endpoint [--statuses-only]")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4], len(os.Args) == 6); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(address, serverName, certificate, banner string, statusesOnly bool) error {
	pem, err := os.ReadFile(certificate)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("cannot read the fixture certificate")
	}
	carriers := make(chan *quic.Conn, 4)
	client := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: serverName},
		QUICConfig: &quic.Config{
			Versions:        []quic.Version{quic.Version1},
			MaxIdleTimeout:  74 * time.Second,
			KeepAlivePeriod: 2 * time.Second,
		},
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			conn, err := quic.DialAddrEarly(ctx, addr, tlsCfg, cfg)
			if err == nil {
				carriers <- conn
			}
			return conn, err
		},
	}
	defer client.Close()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-test-password"))
	for _, probe := range []struct {
		method, host, credentials string
		status                    int
		length                    string
	}{
		{"OPTIONS", address, "", 407, "0"},
		{"CONNECT", "_check", "", 407, "0"},
		{"OPTIONS", address, auth, 405, "0"},
		{"CONNECT", "_check", auth, 200, ""},
		{"CONNECT", "_icmp", auth, 501, ""},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req := (&http.Request{
			Method: probe.method,
			URL:    &url.URL{Scheme: "https", Host: address},
			Host:   probe.host,
			Header: make(http.Header),
		}).WithContext(ctx)
		if probe.credentials != "" {
			req.Header.Set("Proxy-Authorization", probe.credentials)
		}
		response, err := client.RoundTrip(req)
		if err != nil {
			cancel()
			return fmt.Errorf("%s %s: %w", probe.method, probe.host, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if err != nil || len(body) != 0 || response.StatusCode != probe.status ||
			response.Header.Get("Content-Length") != probe.length || response.Header.Get("Date") == "" {
			return fmt.Errorf("%s %s: status %d, header %v, body %q, error %v",
				probe.method, probe.host, response.StatusCode, response.Header, body, err)
		}
	}
	implicit := make(chan error, 1)
	if !statusesOnly {
		go func() { implicit <- checkImplicit(client, address, auth) }()
		if err := keepActive(client, address, banner, auth); err != nil {
			return fmt.Errorf("active request: %w", err)
		}
	}
	if count := len(carriers); count != 1 {
		return fmt.Errorf("expected one carrier for all requests, got %d", count)
	}
	conn := <-carriers
	if state := conn.ConnectionState(); state.Version != quic.Version1 || state.TLS.NegotiatedProtocol != "h3" {
		return fmt.Errorf("expected QUIC v1 and h3, got %v and %q", state.Version, state.TLS.NegotiatedProtocol)
	}
	if statusesOnly {
		fmt.Println("five HTTP/3 responses on one authenticated QUIC carrier")
		return nil
	}
	if err := waitIdle(conn); err != nil {
		return err
	}
	if err := <-implicit; err != nil {
		return fmt.Errorf("implicitly opened stream: %w", err)
	}
	fmt.Println("five HTTP/3 responses, active and implicitly opened streams survived 31s")
	return nil
}

func waitIdle(conn *quic.Conn) error {
	start := time.Now()
	select {
	case <-conn.Context().Done():
		elapsed := time.Since(start)
		var appError *quic.ApplicationError
		err := context.Cause(conn.Context())
		if !errors.As(err, &appError) || appError.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) ||
			elapsed < 29*time.Second || elapsed > 33*time.Second {
			return fmt.Errorf("HTTP/3 idle close after %v: %v", elapsed, err)
		}
		fmt.Printf("HTTP/3 idle close after %.2fs\n", elapsed.Seconds())
		return nil
	case <-time.After(36 * time.Second):
		return errors.New("HTTP/3 carrier still open after 36 seconds with QUIC keepalive")
	}
}

// Sending HEADERS on stream 8 also opens streams 0 and 4. The latter are still
// active without frames of their own until one receives HEADERS and one resets.
func checkImplicit(transport *http3.Transport, address, auth string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 38*time.Second)
	defer cancel()
	config := transport.TLSClientConfig.Clone()
	config.NextProtos = []string{"h3"}
	conn, err := quic.DialAddr(ctx, address, config, transport.QUICConfig.Clone())
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	delayed, err := client.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	reset, err := client.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	ready, err := client.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	probe := func(stream *http3.RequestStream) error {
		until, _ := ctx.Deadline()
		if err := stream.SetDeadline(until); err != nil {
			return err
		}
		if err := stream.SendRequestHeader(&http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: address}, Host: "_check",
			Header: http.Header{"Proxy-Authorization": []string{auth}},
		}); err != nil {
			return err
		}
		if err := stream.Close(); err != nil {
			return err
		}
		response, err := stream.ReadResponse()
		if err != nil {
			return err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || len(body) != 0 || response.StatusCode != http.StatusOK {
			return fmt.Errorf("stream %d got %d, body %q, error %v", stream.StreamID(), response.StatusCode, body, err)
		}
		return nil
	}
	if err := probe(ready); err != nil {
		return err
	}
	time.Sleep(31 * time.Second)
	reset.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	reset.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	if err := probe(delayed); err != nil {
		return err
	}
	return waitIdle(conn)
}

func keepActive(client *http3.Transport, address, banner, auth string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 38*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	request := (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: address},
		Host:   banner,
		Header: http.Header{"Proxy-Authorization": []string{auth}},
		Body:   reader,
	}).WithContext(ctx)
	response, err := client.RoundTrip(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("active request received HTTP %d", response.StatusCode)
	}
	verify := func(expected string) error {
		data := make([]byte, len(expected))
		if _, err := io.ReadFull(response.Body, data); err != nil {
			return err
		}
		if !bytes.Equal(data, []byte(expected)) {
			return fmt.Errorf("expected %q, got %q", expected, data)
		}
		return nil
	}
	if err := verify("SSH-2.0-VISION-TEST\r\n"); err != nil {
		return err
	}
	time.Sleep(31 * time.Second)
	marker := "active QUIC carrier"
	if _, err := io.WriteString(writer, marker); err != nil {
		return err
	}
	if err := verify("OK:" + marker); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, response.Body)
	return err
}
