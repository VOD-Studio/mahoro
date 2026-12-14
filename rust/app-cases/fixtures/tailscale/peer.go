package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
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
