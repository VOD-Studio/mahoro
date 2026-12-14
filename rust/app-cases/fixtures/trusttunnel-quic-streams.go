// Exercise concurrent TrustTunnel requests through the pinned HTTP/3 client.
package main

import (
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
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/qlog"
	"github.com/metacubex/quic-go/qlogwriter"
	"github.com/metacubex/tls"
)

type parameters chan qlog.ParametersSet

func (p parameters) AddProducer() qlogwriter.Recorder { return p }
func (parameters) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (parameters) Close() error                       { return nil }
func (p parameters) RecordEvent(event qlogwriter.Event) {
	if params, ok := event.(qlog.ParametersSet); ok && params.Initiator == qlog.InitiatorRemote && !params.Restore {
		select {
		case p <- params:
		default:
		}
	}
}

func connect(ctx context.Context, client *http3.ClientConn, address, host, auth string) (*http3.RequestStream, error) {
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	until, _ := ctx.Deadline()
	if err := stream.SetDeadline(until); err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: address},
		Host: host, Header: http.Header{"Proxy-Authorization": []string{auth}},
	}
	if err := stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	return stream, nil
}

func checkStatus(stream *http3.RequestStream, expected int) error {
	res, err := stream.ReadResponse()
	if err != nil {
		return err
	}
	if res.StatusCode != expected {
		return fmt.Errorf("stream %d: expected %d, received %d", stream.StreamID(), expected, res.StatusCode)
	}
	return nil
}

func checkConcurrency(ctx context.Context, config *tls.Config, address, banner, auth string) error {
	params := make(parameters, 1)
	conn, err := quic.DialAddr(ctx, address, config, &quic.Config{
		Versions: []quic.Version{quic.Version1},
		Tracer:   func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return params },
	})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	select {
	case p := <-params:
		if p.InitialMaxStreamsBidi != 1<<60 || p.InitialMaxStreamsUni != 100 || p.MaxIdleTimeout != 74*time.Second ||
			p.InitialMaxData != 3<<20 || p.InitialMaxStreamDataBidiLocal != 2<<20 ||
			p.InitialMaxStreamDataBidiRemote != 2<<20 || p.InitialMaxStreamDataUni != 2<<20 {
			return fmt.Errorf("unexpected transport parameters: %+v", p)
		}
	default:
		return errors.New("missing remote transport parameters")
	}

	const count = 1025
	client := (&http3.Transport{}).NewClientConn(conn)
	requests := make([]*http3.RequestStream, count)
	for i := range requests {
		host := "_udp2" // These stay open waiting for the first datagram.
		if i == 0 || i == count-1 {
			host = banner
		}
		requests[i], err = connect(ctx, client, address, host, auth)
		if err != nil {
			return fmt.Errorf("opening request %d: %w", i, err)
		}
	}
	for _, stream := range requests {
		if err := checkStatus(stream, http.StatusOK); err != nil {
			return err
		}
		select {
		case <-stream.Context().Done():
			return fmt.Errorf("stream %d closed too early", stream.StreamID())
		default:
		}
	}
	for _, stream := range []*http3.RequestStream{requests[count-1], requests[0]} {
		marker := fmt.Sprintf("stream %d", stream.StreamID())
		if _, err := io.WriteString(stream, marker); err != nil {
			return err
		}
		expected := "SSH-2.0-VISION-TEST\r\nOK:" + marker
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != expected {
			return fmt.Errorf("echo %q: %q, %v", marker, got, err)
		}
	}
	fmt.Println("QUIC stream credit 2^60/100, 1025 concurrent CONNECT responses, first and last TCP echoes")
	return nil
}

func run(address, sni, certificate, banner string) error {
	pem, err := os.ReadFile(certificate)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid fixture certificate")
	}
	config := &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: []string{"h3"}}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-test-password"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return checkConcurrency(ctx, config, address, banner, auth)
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: trusttunnel-quic-streams endpoint sni certificate banner")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
