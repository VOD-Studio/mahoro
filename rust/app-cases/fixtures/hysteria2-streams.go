// Compare Hysteria 2 listener stream credit and actual multiplexing on one QUIC connection.
package main

import (
	"context"
	"crypto/x509"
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
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

type parameters chan qlog.ParametersSet

func (p parameters) AddProducer() qlogwriter.Recorder { return p }
func (parameters) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (parameters) Close() error                       { return nil }
func (p parameters) RecordEvent(event qlogwriter.Event) {
	if set, ok := event.(qlog.ParametersSet); ok && set.Initiator == qlog.InitiatorRemote && !set.Restore {
		select {
		case p <- set:
		default:
		}
	}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	remote, ca, target := os.Args[1], os.Args[2], os.Args[3]
	cert, err := os.ReadFile(ca)
	check(err)
	config := &tls.Config{ServerName: "localhost", RootCAs: x509.NewCertPool(), NextProtos: []string{"h3"}}
	if !config.RootCAs.AppendCertsFromPEM(cert) {
		panic("missing TLS certificate")
	}
	params := make(parameters, 1)
	conn, err := quic.DialAddr(ctx, remote, config, &quic.Config{
		EnableDatagrams: true,
		Tracer:          func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return params },
	})
	check(err)
	defer conn.CloseWithError(0, "")
	select {
	case p := <-params:
		fmt.Println(p.InitialMaxStreamsBidi, p.InitialMaxStreamsUni, p.MaxIdleTimeout.Milliseconds(),
			p.InitialMaxData, p.InitialMaxStreamDataBidiLocal, p.InitialMaxStreamDataBidiRemote,
			p.InitialMaxStreamDataUni, p.MaxDatagramFrameSize)
	case <-ctx.Done():
		panic("missing remote QUIC parameters")
	}
	client := (&http3.Transport{}).NewClientConn(conn)
	auth := &http.Request{
		Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "hysteria", Path: "/auth"},
		Header: http.Header{"Hysteria-Auth": []string{"sample"}},
	}
	reply, err := client.RoundTrip(auth.WithContext(ctx))
	check(err)
	check(reply.Body.Close())
	if reply.StatusCode != 233 {
		panic(fmt.Sprintf("unexpected HTTP/3 status %d", reply.StatusCode))
	}

	// Send only the TCP frame type on intermediate streams, leaving the server
	// waiting for the address. The highest and lowest IDs must work independently.
	const count = 1025
	streams := make([]*quic.Stream, count)
	header := quicvarint.Append(nil, 0x401)
	deadline, _ := ctx.Deadline()
	for i := range streams {
		streams[i], err = conn.OpenStream()
		check(err)
		check(streams[i].SetDeadline(deadline))
	}
	for i := count - 1; i >= 0; i-- {
		_, err := streams[i].Write(header)
		check(err)
	}
	for _, i := range []int{count - 1, 0, count / 2} {
		stream := streams[i]
		payload := fmt.Sprintf("stream %d", stream.StreamID())
		frame := append(quicvarint.Append(nil, uint64(len(target))), target...)
		_, err := stream.Write(append(append(frame, 0), payload...))
		check(err)
		var status [1]byte
		_, err = io.ReadFull(stream, status[:])
		check(err)
		if status[0] != 0 {
			panic("TCP request rejected")
		}
		reader := quicvarint.NewReader(stream)
		for range 2 { // status message, padding
			n, err := quicvarint.Read(reader)
			check(err)
			_, err = io.CopyN(io.Discard, stream, int64(n))
			check(err)
		}
		received := make([]byte, len(payload))
		_, err = io.ReadFull(stream, received)
		check(err)
		if string(received) != payload {
			panic("wrong TCP echo")
		}
	}
}
