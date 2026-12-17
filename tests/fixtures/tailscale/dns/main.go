// Local recursive resolvers for tailscale-dns-parity.py. The runner gives the
// isolated loopback device the known DoH addresses, with no external routes.
package main

import (
	"compress/gzip"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/tailscale/net/dns/publicdns"
	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--known" {
		for _, endpoint := range publicdns.KnownDoHPrefixes() {
			fmt.Print(endpoint)
			for _, ip := range publicdns.DoHIPsOfBase(endpoint) {
				fmt.Print(" ", ip)
			}
			fmt.Println()
		}
		return
	}
	parent := os.Getenv("MAHORO_TAIL_PARENT_NET")
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || parent == "" || current == parent || len(os.Args) != 4 {
		log.Fatal("run this fixture through tailscale-dns-parity.py")
	}
	log.SetFlags(0)
	leaf, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	for _, server := range []struct {
		ip      string
		h2      bool
		version uint16
	}{
		{"8.8.8.8", true, tls.VersionTLS13},
		{"1.1.1.1", false, tls.VersionTLS13},
		{"9.9.9.9", true, tls.VersionTLS13}, // Not covered by the certificate.
		{"194.242.2.2", true, tls.VersionTLS12},
		{"45.90.28.0", true, tls.VersionTLS13},
		{"76.76.2.22", true, tls.VersionTLS13},
	} {
		ln, err := net.Listen("tcp4", net.JoinHostPort(server.ip, "443"))
		if err != nil {
			log.Fatal(err)
		}
		srv := &http.Server{
			Handler: http.HandlerFunc(serveHTTPS),
			TLSConfig: &tls.Config{
				MinVersion:   server.version,
				MaxVersion:   server.version,
				Certificates: []tls.Certificate{leaf},
			},
		}
		if !server.h2 {
			srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		go func() { log.Fatal(srv.ServeTLS(ln, "", "")) }()
	}

	for _, host := range []string{os.Args[3], "8.8.8.8", "8.8.4.4"} {
		startPlain(host)
	}
	fmt.Println(`{"ready":true}`)
	select {}
}

func startPlain(host string) {
	address := net.JoinHostPort(host, "53")
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		log.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		log.Fatal(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		transport := w.RemoteAddr().Network()
		if len(query.Question) != 1 {
			return
		}
		log.Printf("plain %s %s %s", transport, host, query.Question[0].Name)
		if host == "8.8.8.8" {
			// Keep the primary busy until the delayed backup has answered.
			time.Sleep(time.Second)
			return
		}
		// Leave time for the concurrent transport to arrive on loopback.
		if transport == "udp" {
			time.Sleep(100 * time.Millisecond)
		} else {
			time.Sleep(250 * time.Millisecond)
		}
		_ = w.WriteMsg(answer(query, 211, transport == "udp"))
	})
	go func() { log.Fatal((&dns.Server{PacketConn: udp, Handler: handler}).ActivateAndServe()) }()
	go func() { log.Fatal((&dns.Server{Listener: tcp, Handler: handler}).ActivateAndServe()) }()
}

func answer(query *dns.Msg, last byte, udp bool) *dns.Msg {
	response := new(dns.Msg).SetReply(query)
	response.RecursionAvailable = true
	q := query.Question[0]
	switch strings.Split(q.Name, ".")[0] {
	case "absent":
		response.Rcode = dns.RcodeNameError
		return response
	case "truncate":
		if udp {
			response.Truncated = true
			return response
		}
	case "vpn":
		last = 1
	case "vpn6":
		if q.Qtype == dns.TypeAAAA {
			response.Answer = []dns.RR{&dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 15},
				AAAA: net.ParseIP("fd42:9::1"),
			}}
		}
		return response
	}
	ip := net.IPv4(100, 66, 77, last)
	if last == 1 {
		ip = net.IPv4(10, 42, 9, 1)
	}
	if q.Qtype == dns.TypeA {
		response.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 15},
			A:   ip,
		}}
	}
	return response
}

func serveHTTPS(w http.ResponseWriter, req *http.Request) {
	wire, err := io.ReadAll(io.LimitReader(req.Body, 65536))
	if req.Method == http.MethodGet && req.URL.Path == "/follow" && len(wire) == 0 {
		wire, err = base64.RawURLEncoding.DecodeString(req.URL.Query().Get("dns"))
	}
	var query dns.Msg
	if err != nil || query.Unpack(wire) != nil || len(query.Question) != 1 {
		http.Error(w, "invalid wire query", 400)
		return
	}
	name := query.Question[0].Name
	trace := map[string]any{
		"name": name, "type": query.Question[0].Qtype, "proto": req.ProtoMajor, "method": req.Method, "host": req.Host,
		"sni": req.TLS.ServerName, "path": req.URL.RequestURI(), "rd": query.RecursionDesired,
		"tls": req.TLS.Version, "content-type": req.Header.Get("Content-Type"),
		"accept": req.Header.Get("Accept"), "agent": req.UserAgent(), "remote": req.RemoteAddr,
		"referer": req.Referer(), "encoding": req.Header.Get("Accept-Encoding"),
	}
	data, _ := json.Marshal(trace)
	log.Printf("doh %s", data)
	if req.URL.Path == "/dns-query" {
		switch strings.SplitN(name, ".", 2)[0] {
		case "moved", "found", "see-other":
			status := map[string]int{"moved": 301, "found": 302, "see-other": 303}
			location := "/follow?dns=" + base64.RawURLEncoding.EncodeToString(wire)
			http.Redirect(w, req, location, status[strings.SplitN(name, ".", 2)[0]])
			return
		case "temporary":
			http.Redirect(w, req, "/follow", 307)
			return
		case "permanent":
			http.Redirect(w, req, "https://"+req.Host+"/follow", 308)
			return
		case "cycle":
			hop, _ := strconv.Atoi(req.URL.Query().Get("hop"))
			http.Redirect(w, req, "/dns-query?hop="+strconv.Itoa(hop+1), 307)
			return
		case "foreign":
			http.Redirect(w, req, "https://cloudflare-dns.com/follow", 307)
			return
		}
	}
	if strings.HasPrefix(name, "unavailable.") || strings.HasPrefix(name, "fallback.") {
		http.Error(w, "temporary failure", 503)
		return
	}
	if strings.HasPrefix(name, "wrong-type.") {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/dns-message")
	}
	last := byte(212)
	if req.Host == "dns.google" {
		last = 213
	}
	reply, err := answer(&query, last, false).Pack()
	if err != nil {
		return
	}
	switch strings.SplitN(name, ".", 2)[0] {
	case "compressed", "members":
		w.Header().Set("Content-Encoding", "gzip")
		output := gzip.NewWriter(w)
		if strings.HasPrefix(name, "members.") {
			_, _ = output.Write(reply[:12])
			_ = output.Close()
			output.Reset(w)
			reply = reply[12:]
		}
		_, _ = output.Write(reply)
		_ = output.Close()
	case "bad-compression":
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(reply)
	default:
		_, _ = w.Write(reply)
	}
}
