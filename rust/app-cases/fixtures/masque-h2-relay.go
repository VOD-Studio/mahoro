package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"

	"github.com/metacubex/quic-go/quicvarint"
)

func main() {
	cert := flag.String("cert", "", "relay certificate")
	key := flag.String("key", "", "relay private key")
	client := flag.String("client-spki", "", "required client public key in DER")
	tunFD := flag.Int("tun-fd", 3, "inherited interface descriptor")
	port := flag.Int("port", 0, "listen port")
	status := flag.Int("status", 200, "response status")
	tls12 := flag.Bool("tls12", false, "only negotiate TLS 1.2")
	tls12Signature := flag.String("tls12-signature", "", "force the TLS 1.2 ECDSA server signature (sha256, sha384 or sha512)")
	tls12Cipher := flag.Uint("tls12-cipher", 0, "require a TLS 1.2 cipher suite by ID")
	emptyClientCert := flag.Bool("empty-client-cert", false, "request a client certificate in TLS 1.3 and expect none")
	keyExchange := flag.Uint("key-exchange", 0, "require the TLS named group by ID")
	sni := flag.String("sni", "consumer-masque.cloudflareclient.com", "expected TLS server name")
	authority := flag.String("authority", "masque.example.test:443", "expected CONNECT authority")
	flag.Parse()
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
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	server := &http.Server{
		Protocols: protocols,
		TLSConfig: &tls.Config{
			ClientAuth: tls.RequireAnyClientCert,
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
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if *tls12Cipher != 0 && (r.TLS.Version != tls.VersionTLS12 || r.TLS.CipherSuite != uint16(*tls12Cipher)) {
				http.Error(w, "unexpected TLS cipher", http.StatusBadRequest)
				return
			}
			if *keyExchange != 0 && r.TLS.CurveID != tls.CurveID(*keyExchange) {
				http.Error(w, "unexpected key exchange group", http.StatusBadRequest)
				return
			}
			if *emptyClientCert && (r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) != 0) {
				http.Error(w, "expected TLS 1.3 with no client certificate", http.StatusBadRequest)
				return
			}
			if r.Method != http.MethodConnect || r.ProtoMajor != 2 || r.Host != *authority ||
				r.TLS.ServerName != *sni || r.Header.Get("Cf-Connect-Proto") != "cf-connect-ip" ||
				r.Header.Get("Pq-Enabled") != "false" || r.Header.Get("User-Agent") != "" {
				log.Printf("unexpected request: %s %s %s %s %v", r.Method, r.Proto, r.Host, r.TLS.ServerName, r.Header)
				http.Error(w, "unexpected MASQUE request", http.StatusBadRequest)
				return
			}
			fmt.Println("CONNECT")
			w.WriteHeader(*status)
			if *status != http.StatusOK {
				return
			}
			flush := w.(http.Flusher).Flush
			flush()
			// Unknown capsule and an invalid IPv4 packet precede the IP traffic.
			writeCapsule(w, 64, []byte("ignored capsule"))
			writeCapsule(w, 0, []byte{0x40})
			flush()
			done := make(chan struct{})
			go func() {
				defer close(done)
				readPackets(r.Body, tun)
			}()
			for {
				select {
				case <-done:
					return
				case <-r.Context().Done():
					return
				case packet, ok := <-packets:
					if !ok || writeCapsule(w, 0, packet) != nil {
						return
					}
					flush()
				}
			}
		}),
	}
	if *keyExchange != 0 {
		server.TLSConfig.CurvePreferences = []tls.CurveID{tls.CurveID(*keyExchange)}
	}
	if *emptyClientCert {
		server.TLSConfig.MinVersion = tls.VersionTLS13
		server.TLSConfig.ClientAuth = tls.RequestClientCert
	}
	if *tls12 || *tls12Signature != "" || *tls12Cipher != 0 {
		server.TLSConfig.MinVersion = tls.VersionTLS12
		server.TLSConfig.MaxVersion = tls.VersionTLS12
	}
	if *tls12Signature != "" || *tls12Cipher != 0 {
		identity, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		if *tls12Signature != "" {
			var scheme tls.SignatureScheme
			switch *tls12Signature {
			case "sha256":
				scheme = tls.ECDSAWithP256AndSHA256
			case "sha384":
				scheme = tls.ECDSAWithP384AndSHA384
			case "sha512":
				scheme = tls.ECDSAWithP521AndSHA512
			default:
				log.Fatal("invalid TLS 1.2 signature")
			}
			identity.SupportedSignatureAlgorithms = []tls.SignatureScheme{scheme}
		}
		server.TLSConfig.Certificates = []tls.Certificate{identity}
		*cert, *key = "", ""
	}
	if *tls12Cipher != 0 {
		server.HTTP2 = &http.HTTP2Config{PermitProhibitedCipherSuites: true}
		server.TLSConfig.GetConfigForClient = func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			// Force the cipher after the listener's HTTP/2 setup checks the default suites.
			config := server.TLSConfig.Clone()
			config.GetConfigForClient = nil
			config.NextProtos = []string{"h2"}
			config.CipherSuites = []uint16{uint16(*tls12Cipher)}
			return config, nil
		}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	log.Fatal(server.ServeTLS(listener, *cert, *key))
}

func writeCapsule(w io.Writer, kind uint64, data []byte) error {
	header := quicvarint.Append(nil, kind)
	header = quicvarint.Append(header, uint64(len(data)))
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readPackets(in io.Reader, tun io.Writer) {
	reader := quicvarint.NewReader(in)
	for {
		kind, err := quicvarint.Read(reader)
		if err != nil {
			return
		}
		length, err := quicvarint.Read(reader)
		if err != nil || kind != 0 || length > 65575 {
			log.Printf("invalid outbound capsule: type=%d length=%d error=%v", kind, length, err)
			return
		}
		packet := make([]byte, length)
		if _, err := io.ReadFull(reader, packet); err != nil {
			return
		}
		if _, err := tun.Write(packet); err != nil {
			log.Print(err)
			return
		}
	}
}
