package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

func main() {
	cert := flag.String("cert", "", "relay certificate")
	key := flag.String("key", "", "relay private key")
	client := flag.String("client-spki", "", "required client public key in DER")
	tunFD := flag.Int("tun-fd", 3, "inherited interface descriptor")
	port := flag.Int("port", 0, "listen port")
	status := flag.Int("status", 200, "response status")
	datagrams := flag.Bool("datagrams", true, "enable HTTP/3 datagrams")
	emptyClientCert := flag.Bool("empty-client-cert", false, "request a client certificate and expect none")
	keyExchange := flag.Uint("key-exchange", 0, "require the TLS named group by ID")
	authority := flag.String("authority", "masque.example.test", "expected wire authority")
	escapedPath := flag.String("escaped-path", "/some/path", "expected escaped request path")
	rawPath := flag.String("raw-path", "", "expected raw path as stored by Go's URL parser")
	rawQuery := flag.String("raw-query", "query=1", "expected query string")
	flag.Parse()
	identity, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	spki, err := os.ReadFile(*client)
	if err != nil {
		log.Fatal(err)
	}
	tun := os.NewFile(uintptr(*tunFD), "relay interface")
	packets := make(chan []byte, 64)
	go func() {
		defer close(packets)
		for {
			buf := make([]byte, 65575)
			n, err := tun.Read(buf)
			if err != nil {
				return
			}
			packets <- buf[:n]
		}
	}()
	clientAuth := tls.RequireAnyClientCert
	if *emptyClientCert {
		clientAuth = tls.RequestClientCert
	}
	var curves []tls.CurveID
	if *keyExchange != 0 {
		curves = []tls.CurveID{tls.CurveID(*keyExchange)}
	}
	server := &http3.Server{
		EnableDatagrams: *datagrams,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates:     []tls.Certificate{identity},
			ClientAuth:       clientAuth,
			CurvePreferences: curves,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if *emptyClientCert && len(raw) == 0 {
					return nil
				}
				if len(raw) != 1 {
					return errors.New("expected one client certificate")
				}
				leaf, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) {
					return errors.New("unexpected client public key")
				}
				return nil
			},
		}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if *keyExchange != 0 && r.TLS.CurveID != tls.CurveID(*keyExchange) {
				http.Error(w, "unexpected key exchange group", http.StatusBadRequest)
				return
			}
			if *emptyClientCert && len(r.TLS.PeerCertificates) != 0 {
				http.Error(w, "expected no client certificate", http.StatusBadRequest)
				return
			}
			if !*datagrams || r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" ||
				r.Host != *authority || r.URL.Scheme != "https" || r.URL.EscapedPath() != *escapedPath ||
				r.URL.RawPath != *rawPath || r.URL.RawQuery != *rawQuery ||
				r.TLS.ServerName != "consumer-masque.cloudflareclient.com" ||
				r.Header.Get(http3.CapsuleProtocolHeader) != "?1" || r.Header.Get("User-Agent") != "" ||
				r.Header.Get("Accept-Encoding") != "" || r.Header.Get("Authorization") != "" {
				log.Printf("unexpected CONNECT: method=%s proto=%s URL=%+v SNI=%s headers=%v", r.Method, r.Proto, r.URL, r.TLS.ServerName, r.Header)
				fmt.Println("INVALID CONNECT")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			peer := w.(http3.Settingser)
			select {
			case <-peer.ReceivedSettings():
			case <-r.Context().Done():
				return
			}
			settings := peer.Settings()
			if !settings.EnableDatagrams || settings.Other[0x276] != 1 {
				log.Printf("unexpected HTTP/3 SETTINGS: %+v", settings)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set(http3.CapsuleProtocolHeader, "?1")
			w.WriteHeader(*status)
			if *status < 200 || *status >= 300 {
				return
			}
			stream := w.(http3.HTTPStreamer).HTTPStream()
			defer stream.Close()
			defer stream.CancelRead(0)
			parser := http3.NewCapsuleParser(stream)
			kind, body, err := parser.Next()
			if err != nil || kind != 3 {
				log.Printf("expected ROUTE_ADVERTISEMENT, got %d: %v", kind, err)
				return
			}
			expected := routes()
			route, err := io.ReadAll(io.LimitReader(body, int64(len(expected)+1)))
			if err != nil || !bytes.Equal(route, expected) {
				log.Printf("unexpected routes: %x: %v", route, err)
				return
			}
			fmt.Println("CONNECT-IP")
			if *status != http.StatusOK {
				return
			}
			// Real proxies can assign addresses and advertise routes while forwarding packets.
			for _, capsule := range []struct {
				kind uint64
				data []byte
			}{
				{64, []byte("unknown capsule")},
				{1, []byte{0, 4, 10, 231, 56, 2, 32}},
				{3, expected},
			} {
				wire := quicvarint.Append(nil, capsule.kind)
				wire = quicvarint.Append(wire, uint64(len(capsule.data)))
				if _, err := stream.Write(append(wire, capsule.data...)); err != nil {
					return
				}
			}
			_ = stream.SendDatagram([]byte{1, 0xff}) // Unknown context.
			_ = stream.SendDatagram([]byte{0, 0x40}) // Truncated IPv4.
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					wire, err := stream.ReceiveDatagram(r.Context())
					if err != nil {
						return
					}
					id, offset, err := quicvarint.Parse(wire)
					if err != nil || id != 0 {
						log.Printf("invalid CONNECT-IP datagram: %x", wire)
						return
					}
					if _, err := tun.Write(wire[offset:]); err != nil {
						log.Print(err)
						return
					}
				}
			}()
			for {
				select {
				case <-done:
					return
				case <-r.Context().Done():
					return
				case packet, ok := <-packets:
					if !ok {
						return
					}
					if err := stream.SendDatagram(append([]byte{0}, packet...)); err != nil {
						log.Print(err)
					}
				}
			}
		}),
	}
	socket, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		log.Fatal(err)
	}
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	go func() {
		<-interrupt
		_ = server.Close()
		_ = socket.Close()
	}()
	fmt.Println(socket.LocalAddr().(*net.UDPAddr).Port)
	if err := server.Serve(socket); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func routes() []byte {
	v4 := []byte{4, 0, 0, 0, 0, 255, 255, 255, 255, 0}
	v6 := append([]byte{6}, make([]byte, 16)...)
	v6 = append(v6, bytes.Repeat([]byte{255}, 16)...)
	return append(append(v4, v6...), 0)
}
