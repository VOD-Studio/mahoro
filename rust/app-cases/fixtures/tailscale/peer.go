package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: peer state-dir control-url hostname local-key-file")
	}
	key, err := os.ReadFile(os.Args[4])
	if err != nil {
		log.Fatal(err)
	}
	envknob.SetNoLogsNoSupport()
	server := &tsnet.Server{
		Dir: os.Args[1], ControlURL: os.Args[2], Hostname: os.Args[3],
		AuthKey: strings.TrimSpace(string(key)),
		Logf:    func(string, ...any) {},
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if _, err := server.Up(ctx); err != nil {
		log.Fatal(err)
	}
	v4, v6 := server.TailscaleIPs()
	tcp, err := server.Listen("tcp", ":0")
	if err != nil {
		log.Fatal(err)
	}
	defer tcp.Close()
	udp, err := server.ListenPacket("udp", net.JoinHostPort(v4.String(), "0"))
	if err != nil {
		log.Fatal(err)
	}
	defer udp.Close()
	if os.Getenv("MAHORO_TAIL_SPLIT_DNS") == "1" {
		stop, err := serveDNS(server, v4.String(), os.Args[3] == "seed-deep")
		if err != nil {
			log.Fatal(err)
		}
		defer stop()
	}
	if os.Getenv("MAHORO_TAIL_PEER_DOH") == "1" {
		listener, err := server.Listen("tcp", ":15354")
		if err != nil {
			log.Fatal(err)
		}
		defer listener.Close()
		go func() { _ = http.Serve(listener, http.HandlerFunc(peerDNS)) }()
		for _, endpoint := range []string{"127.0.0.1:15354", "[::1]:15354"} {
			local, err := net.Listen("tcp", endpoint)
			if err != nil {
				log.Fatal(err)
			}
			defer local.Close()
			go func() { _ = http.Serve(local, http.HandlerFunc(peerDNS)) }()
		}
	}
	result := map[string]string{
		"host": os.Args[3], "ipv4": v4.String(), "ipv6": v6.String(),
		"tcp": tcp.Addr().String(), "udp": udp.LocalAddr().String(),
	}
	if os.Getenv("MAHORO_TAIL_IPV6") == "1" {
		udp6, err := server.ListenPacket("udp", net.JoinHostPort(v6.String(), "0"))
		if err != nil {
			log.Fatal(err)
		}
		defer udp6.Close()
		result["udp6"] = udp6.LocalAddr().String()
		go echoDatagrams(udp6)
		if os.Getenv("MAHORO_TAIL_SPLIT_DNS") == "1" {
			stop, err := serveDNS(server, v6.String(), os.Args[3] == "seed-deep")
			if err != nil {
				log.Fatal(err)
			}
			defer stop()
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			stream, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				if _, err := io.Copy(stream, stream); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}()
		}
	}()
	echoDatagrams(udp)
}

func peerDNS(w http.ResponseWriter, req *http.Request) {
	wire, err := io.ReadAll(io.LimitReader(req.Body, 65536))
	var query dns.Msg
	if err != nil || query.Unpack(wire) != nil || len(query.Question) != 1 {
		http.Error(w, "invalid DNS request", 400)
		return
	}
	question := query.Question[0]
	trace, _ := json.Marshal(map[string]any{
		"name": question.Name, "type": question.Qtype, "path": req.URL.RequestURI(),
		"host": req.Host, "method": req.Method, "agent": req.UserAgent(), "proto": req.ProtoMajor,
		"content-type": req.Header.Get("Content-Type"), "accept": req.Header.Get("Accept"),
		"remote": req.RemoteAddr, "rd": query.RecursionDesired,
	})
	fmt.Fprintf(os.Stderr, "peer-doh %s\n", trace)
	if strings.HasPrefix(question.Name, "redirect.") && req.URL.Path != "/follow" {
		http.Redirect(w, req, "/follow", http.StatusTemporaryRedirect)
		return
	}
	if strings.HasPrefix(question.Name, "dual-hop.") && req.URL.Path != "/moved" {
		http.Redirect(w, req, "http://[fd7a:115c:a1e0:84::1]:15354/moved", http.StatusPermanentRedirect)
		return
	}
	if strings.HasPrefix(question.Name, "unavailable.") {
		http.Error(w, "offline", 503)
		return
	}
	switch req.URL.Path {
	case "/fast":
		time.Sleep(50 * time.Millisecond)
	case "/slow":
		time.Sleep(300 * time.Millisecond)
	}
	if req.URL.Path == "/fast" && strings.HasPrefix(question.Name, "transport.") {
		http.Error(w, "connection failed", http.StatusBadGateway)
		return
	}
	reply := new(dns.Msg).SetReply(&query)
	reply.RecursionAvailable = true
	header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 45}
	switch {
	case req.URL.Path == "/fast" && strings.HasPrefix(question.Name, "refused."):
		reply.Rcode = dns.RcodeRefused
	case req.URL.Path == "/fast" && strings.HasPrefix(question.Name, "servfail."):
		reply.Rcode = dns.RcodeServerFailure
	case strings.HasPrefix(question.Name, "absent."):
		reply.Rcode = dns.RcodeNameError
	case question.Qtype == dns.TypeA:
		reply.Answer = []dns.RR{&dns.A{Hdr: header, A: net.IPv4(100, 66, 77, 1)}}
	case question.Qtype == dns.TypeAAAA:
		reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.ParseIP("fd7a:115c:a1e0:84::1")}}
	}
	w.Header().Set("Content-Type", "application/dns-message")
	replyWire, err := reply.Pack()
	if err == nil {
		_, _ = w.Write(replyWire)
	}
}

func echoDatagrams(udp net.PacketConn) {
	payload := make([]byte, 65536)
	for {
		n, from, err := udp.ReadFrom(payload)
		if err != nil {
			log.Fatal(err)
		}
		if os.Getenv("MAHORO_PACKET_PROBE") == "1" && bytes.HasPrefix(payload[:n], []byte("window ")) {
			// A small request elicits an independently sized response, so
			// listener truncation cannot hide the outbound receive boundary.
			var size, delay int
			var value byte
			if _, err := fmt.Sscanf(string(payload[:n]), "window %d %d %d", &size, &value, &delay); err == nil &&
				size >= 0 && size <= 65507 && delay >= 0 && delay <= 10000 {
				time.AfterFunc(time.Duration(delay)*time.Millisecond, func() {
					_, _ = udp.WriteTo(bytes.Repeat([]byte{value}, size), from)
				})
			}
			continue
		}
		if _, err := udp.WriteTo(payload[:n], from); err != nil {
			log.Fatal(err)
		}
	}
}

func serveDNS(server *tsnet.Server, ip string, deep bool) (func(), error) {
	address := net.JoinHostPort(ip, "53")
	udp, err := server.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	tcp, err := server.Listen("tcp", address)
	if err != nil {
		udp.Close()
		return nil, err
	}
	records := map[string]string{
		"text.split.mahoro.test.":       "TXT \"proof\" \"peer-one\"",
		"mail.deep.split.mahoro.test.":  "MX 17 mx.deep.split.mahoro.test.",
		"_echo._tcp.split.mahoro.test.": "SRV 3 21 8443 service.split.mahoro.test.",
		"web.deep.split.mahoro.test.":   "HTTPS 4 . alpn=h2,h3 port=8443",
		"svc.deep.split.mahoro.test.":   "SVCB 2 target.deep.split.mahoro.test. alpn=h3 ipv4hint=100.66.77.242",
		"text.deep.search.mahoro.test.": "TXT \"search\" \"peer-two\"",
	}
	handler := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg).SetReply(request)
		response.RecursionAvailable = true
		if len(request.Question) != 1 {
			return
		}
		question := request.Question[0]
		transport := writer.RemoteAddr().Network()
		fmt.Fprintf(os.Stderr, "split DNS %s %s\n", transport, question.Name)
		var answer net.IP
		switch question.Name {
		case "forward.split.mahoro.test.":
			answer = net.IPv4(100, 66, 77, 240)
		case "truncate.split.mahoro.test.":
			answer = net.IPv4(100, 66, 77, 241)
			response.Truncated = transport == "udp"
		case "forward.deep.split.mahoro.test.":
			if deep {
				answer = net.IPv4(100, 66, 77, 242)
			} else {
				answer = net.IPv4(100, 66, 77, 243)
			}
		case "forward.raced.split.mahoro.test.":
			if deep {
				answer = net.IPv4(100, 66, 77, 244)
			} else {
				response.Rcode = dns.RcodeServerFailure
			}
		case "forward.global.mahoro.test.", "forward.notsplit.mahoro.test.", "truncate.global.mahoro.test.":
			if deep {
				answer = net.IPv4(100, 66, 77, 248)
				response.Truncated = strings.HasPrefix(question.Name, "truncate.") && transport == "udp"
			} else {
				answer = net.IPv4(100, 66, 77, 249)
			}
		case "stream.split.mahoro.test.", "packet.split.mahoro.test.", "stream.global.mahoro.test.", "packet.global.mahoro.test.":
			answer = net.IPv4(100, 66, 77, 1)
		case "stream.v6split.mahoro.test.", "packet.v6split.mahoro.test.", "forward.v6split.mahoro.test.":
			if question.Qtype == dns.TypeAAAA && strings.Contains(ip, ":") {
				response.Answer = []dns.RR{&dns.AAAA{
					Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 13},
					AAAA: net.ParseIP(ip),
				}}
			}
		case "vpn6.v6split.mahoro.test.", "vpn6.split.mahoro.test.", "vpn6.global.mahoro.test.":
			if strings.Contains(question.Name, ".v6split.") != strings.Contains(ip, ":") {
				response.Rcode = dns.RcodeNameError
			} else if question.Qtype == dns.TypeAAAA {
				response.Answer = []dns.RR{&dns.AAAA{
					Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 13},
					AAAA: net.ParseIP("fd42:9::1"),
				}}
			}
		case "vpn.v6split.mahoro.test.":
			if strings.Contains(ip, ":") {
				answer = net.IPv4(10, 42, 9, 1)
			} else {
				response.Rcode = dns.RcodeNameError
			}
		case "vpn.split.mahoro.test.", "vpn.global.mahoro.test.":
			answer = net.IPv4(10, 42, 9, 1)
		case "forward.search.mahoro.test.":
			if deep {
				answer = net.IPv4(100, 66, 77, 245)
			} else {
				answer = net.IPv4(100, 66, 77, 246)
			}
		default:
			definition, ok := records[question.Name]
			if !ok || strings.Contains(question.Name, ".deep.") != deep {
				response.Rcode = dns.RcodeNameError
				break
			}
			record, err := dns.NewRR(question.Name + " 13 IN " + definition)
			if err != nil {
				log.Fatal(err)
			}
			if record.Header().Rrtype == question.Qtype {
				response.Answer = []dns.RR{record}
			}
		}
		if answer != nil && !response.Truncated && question.Qtype == dns.TypeA {
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 13},
				A:   answer,
			}}
		}
		// A normal UDP response wins, with time for the parallel TCP request to arrive.
		if transport == "tcp" {
			time.Sleep(350 * time.Millisecond)
		} else {
			time.Sleep(150 * time.Millisecond)
		}
		_ = writer.WriteMsg(response)
	})
	go func() { _ = (&dns.Server{PacketConn: udp, Handler: handler}).ActivateAndServe() }()
	go func() { _ = (&dns.Server{Listener: tcp, Handler: handler}).ActivateAndServe() }()
	return func() {
		tcp.Close()
		udp.Close()
	}, nil
}
