package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/http"
	quic "github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
	"github.com/miekg/dns"
)

var (
	log         = json.NewEncoder(os.Stdout)
	logMu       sync.Mutex
	reconnected atomic.Bool
	stalled     atomic.Bool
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
	if label == "stall" && stalled.CompareAndSwap(false, true) {
		<-conn.Context().Done()
		return nil
	}
	reply := dnsReply(&req, label)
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

func dnsReply(request *dns.Msg, label string) *dns.Msg {
	var reply dns.Msg
	reply.SetReply(request)
	reply.RecursionAvailable = true
	question := request.Question[0]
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
	return &reply
}

func answerHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || (r.URL.Path != "/custom/dns-query" && r.URL.Path != "/redirect/dns-query") || len(r.URL.Query()) != 1 || r.Header.Get("Accept") != "application/dns-message" {
		emit(map[string]any{"event": "error", "error": fmt.Sprintf("unexpected HTTP request %v %s %v", r.Method, r.URL, r.Header)})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	var request dns.Msg
	if err != nil || request.Unpack(wire) != nil || request.Id != 0 || len(request.Question) != 1 {
		emit(map[string]any{"event": "error", "error": "invalid HTTP DNS request"})
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	label := strings.SplitN(request.Question[0].Name, ".", 2)[0]
	emit(map[string]any{"event": "http", "label": label, "remote": r.RemoteAddr, "proto": r.ProtoMajor, "sni": r.TLS.ServerName, "path": r.URL.Path, "host": r.Host})
	if r.URL.Path == "/custom/dns-query" {
		redirect := "/redirect/dns-query?" + r.URL.RawQuery
		switch label {
		case "redirect-relative":
			http.Redirect(w, r, redirect, http.StatusMovedPermanently)
			return
		case "redirect-cross":
			_, port, err := net.SplitHostPort(r.Host)
			if err != nil {
				panic(err)
			}
			http.Redirect(w, r, "https://peer.test:"+port+redirect, http.StatusFound)
			return
		case "redirect-pinned":
			http.Redirect(w, r, "https://unresolvable.test:1"+redirect, http.StatusTemporaryRedirect)
			return
		}
	}
	if label == "status" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	reply := dnsReply(&request, label)
	if label == "wrong-id" {
		reply.Id = 1
	}
	wire, err = reply.Pack()
	if err != nil {
		panic(err)
	}
	w.Header().Set("Content-Type", "application/dns-message")
	if label == "incomplete" {
		wire = wire[:len(wire)-1]
	}
	w.Write(wire)
}

func serveHTTP3(cert tls.Certificate, listen string) {
	address, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		panic(err)
	}
	socket, err := net.ListenUDP("udp", address)
	if err != nil {
		panic(err)
	}
	defer socket.Close()
	server := http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler:   http.HandlerFunc(answerHTTP),
	}
	emit(map[string]any{"event": "ready", "port": socket.LocalAddr().(*net.UDPAddr).Port})
	panic(server.Serve(socket))
}

func serveHTTP2(cert tls.Certificate, listen string) {
	socket, err := net.Listen("tcp", listen)
	if err != nil {
		panic(err)
	}
	defer socket.Close()
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	server := http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler:   http.HandlerFunc(answerHTTP),
		Protocols: &protocols,
		ErrorLog:  stdlog.New(io.Discard, "", 0),
	}
	emit(map[string]any{"event": "ready", "port": socket.Addr().(*net.TCPAddr).Port})
	panic(server.ServeTLS(socket, "", ""))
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
	if len(os.Args) == 5 && os.Args[4] == "h3" {
		serveHTTP3(cert, os.Args[3])
		return
	}
	if len(os.Args) == 5 && os.Args[4] == "h2" {
		serveHTTP2(cert, os.Args[3])
		return
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}
	if len(os.Args) == 5 && os.Args[4] == "slow-doq" {
		tlsConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(150 * time.Millisecond)
			return nil, nil
		}
	}
	listener, err := quic.ListenAddr(os.Args[3], tlsConfig, nil)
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
