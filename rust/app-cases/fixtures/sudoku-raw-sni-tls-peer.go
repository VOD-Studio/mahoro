// Records the exact ClientHello name and certificate alert on a local TLS connection.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: peer <1.2|1.3> <fixture-ca.pem>")
	}
	version := uint16(tls.VersionTLS13)
	switch os.Args[1] {
	case "1.2":
		version = tls.VersionTLS12
	case "1.3":
	default:
		log.Fatal("invalid TLS version")
	}
	cert := certificate(os.Args[2])
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	output := json.NewEncoder(os.Stdout)
	var mu sync.Mutex
	emit := func(event map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if err := output.Encode(event); err != nil {
			log.Print(err)
		}
	}

	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	for {
		raw, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer raw.Close()
			var sni string
			alpn := []string{}
			config := &tls.Config{
				MinVersion: version, MaxVersion: version, Certificates: []tls.Certificate{cert},
				NextProtos: []string{"h2", "http/1.1"},
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					sni = hello.ServerName
					alpn = append(alpn, hello.SupportedProtos...)
					return nil, nil
				},
			}
			conn := tls.Server(raw, config)
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			err := conn.Handshake()
			status := ""
			if err != nil {
				status = err.Error()
			}
			emit(map[string]any{"event": "handshake", "sni": sni, "alpn": alpn, "error": status})
		}()
	}
}

func certificate(caPath string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"xn--bcher-kva.fixture.test"},
		IsCA:     true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
