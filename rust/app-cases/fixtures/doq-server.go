package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	"github.com/miekg/dns"
)

var (
	log         = json.NewEncoder(os.Stdout)
	logMu       sync.Mutex
	reconnected atomic.Bool
)

func emit(event map[string]any) {
	logMu.Lock()
	defer logMu.Unlock()
	if err := log.Encode(event); err != nil {
		panic(err)
	}
}

func answer(conn *quic.Conn, stream *quic.Stream, connection int) error {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(4 * time.Second))
	var size uint16
	if err := binary.Read(stream, binary.BigEndian, &size); err != nil {
		return err
	}
	wire := make([]byte, size)
	if _, err := io.ReadFull(stream, wire); err != nil {
		return err
	}
	if n, err := stream.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		return fmt.Errorf("expected a FIN after the query, got %d bytes and %v", n, err)
	}
	var req dns.Msg
	if err := req.Unpack(wire); err != nil {
		return err
	}
	if req.Id != 0 || len(req.Question) != 1 {
		return fmt.Errorf("invalid query ID or question count: %d/%d", req.Id, len(req.Question))
	}
	question := req.Question[0]
	label := strings.SplitN(question.Name, ".", 2)[0]
	emit(map[string]any{"event": "query", "connection": connection, "label": label, "type": question.Qtype})
	if label == "reconnect" && reconnected.CompareAndSwap(false, true) {
		return conn.CloseWithError(0, "renew")
	}
	var reply dns.Msg
	reply.SetReply(&req)
	reply.RecursionAvailable = true
	if question.Qtype == dns.TypeA {
		ip := "192.0.2.101"
		if label == "peer" || label == "alias" {
			ip = "127.0.0.1"
		}
		reply.Answer = append(reply.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP(ip),
		})
	}
	wire, err := reply.Pack()
	if err != nil {
		return err
	}
	size = uint16(len(wire))
	if label == "incomplete" {
		size++
	}
	if err := binary.Write(stream, binary.BigEndian, size); err != nil {
		return err
	}
	_, err = stream.Write(wire)
	return err
}

func serve(conn *quic.Conn, connection int) {
	tls := conn.ConnectionState().TLS
	emit(map[string]any{"event": "connection", "connection": connection, "sni": tls.ServerName})
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			if err := answer(conn, stream, connection); err != nil && conn.Context().Err() == nil {
				emit(map[string]any{"event": "error", "error": err.Error()})
			}
		}()
	}
}

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	listener, err := quic.ListenAddr(os.Args[3], &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.UDPAddr).Port})
	for i := 0; ; i++ {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			panic(err)
		}
		go serve(conn, i)
	}
}
