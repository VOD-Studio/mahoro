// Loopback peer for the Rust TLSMirror stream interoperability test.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/transport/tlsmirror"
	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: probe (cover|cover-alert) PROFILE | (client|server|deadline-server) PROFILE ADDRESS [CONTROL] | (randomized-hellos|shadowtls-v3-randomized-hellos|shadowtls-v3-randomized-retries) COUNT")
	}
	mode, profile := args[0], args[1]
	if mode == "randomized-hellos" || mode == "shadowtls-v3-randomized-hellos" || mode == "shadowtls-v3-randomized-retries" {
		count, err := strconv.Atoi(profile)
		if err != nil || count < 1 || count > 256 {
			return fmt.Errorf("randomized-hellos requires a count from 1 to 256")
		}
		return randomizedHellos(count, mode)
	}
	if mode == "cover" || mode == "cover-alert" {
		return serveCover(profile, args[2:], mode == "cover-alert")
	}
	deadline := mode == "deadline-server"
	if deadline {
		mode = "server"
	}
	enrolled := profile == "enrolled"
	extra := 0
	if enrolled && mode == "client" {
		extra = 1
	}
	if len(args) != 3+extra {
		return fmt.Errorf("missing peer address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	config := tlsmirror.Config{PrimaryKey: base64.StdEncoding.EncodeToString(key[:])}
	if profile != "basic" {
		config.TransportLayerPadding.Enabled = true
		config.SequenceWatermarkingEnabled = true
		config.DeferInstanceDerivedWrite.BaseNanoseconds = uint64(25 * time.Millisecond)
	}
	if profile == "tls12" {
		config.ExplicitNonceCipherSuites = tlsmirror.RecommendedExplicitNonceCipherSuites
	}
	if enrolled {
		config.ConnectionEnrolment = &tlsmirror.ConnectionEnrolment{}
	}
	dialer := net.Dialer{}
	var conn net.Conn
	var err error
	switch mode {
	case "server":
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Println(listener.Addr())
		if enrolled {
			control, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return err
			}
			defer control.Close()
			fmt.Println(control.Addr())
			go serveEnrollment(ctx, control, config.PrimaryKey)
		}
		carrier, err := listener.Accept()
		if err != nil {
			return err
		}
		defer carrier.Close()
		forward, err := dialer.DialContext(ctx, "tcp", args[2])
		if err != nil {
			return err
		}
		defer forward.Close()
		conn, err = tlsmirror.ServeConnReady(ctx, carrier, forward, config)
		if err != nil {
			return err
		}
	case "client":
		carrier, err := dialer.DialContext(ctx, "tcp", args[2])
		if err != nil {
			return err
		}
		defer carrier.Close()
		clientConfig := tlsmirror.ClientConfig{
			Config: config, ServerName: "localhost", SkipCertVerify: true,
		}
		if enrolled {
			host, err := tlsmirror.ServerIdentifierHost(key[:])
			if err != nil {
				return err
			}
			clientConfig.EnrollmentDialer = func(ctx context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" || address != net.JoinHostPort(host, "80") {
					return nil, fmt.Errorf("unexpected enrollment address %q %q", network, address)
				}
				return dialer.DialContext(ctx, "tcp", args[3])
			}
		}
		conn, err = tlsmirror.Dial(ctx, carrier, clientConfig)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	defer conn.Close()
	if deadline {
		return deadlineExchange(conn)
	}
	local, remote := byte('S'), byte('C')
	if mode == "client" {
		local, remote = remote, local
	}
	if err = conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	written := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, bytes.NewReader(traffic(local)))
		written <- err
	}()
	expected := traffic(remote)
	actual := make([]byte, len(expected))
	if _, err = io.ReadFull(conn, actual); err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return fmt.Errorf("unexpected traffic from %c", remote)
	}
	if err = <-written; err != nil {
		return err
	}
	fmt.Println("passed")
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

func deadlineExchange(conn net.Conn) error {
	var data [1]byte
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 'a' {
		return fmt.Errorf("initial deadline test byte: %q, %v", data, err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		return err
	}
	if _, err := conn.Read(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("idle TLSMirror read: %v", err)
	}
	fmt.Println("read deadline expired")
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 'b' {
		return fmt.Errorf("subsequent deadline test byte: %q, %v", data, err)
	}
	if _, err := conn.Write([]byte("resumed")); err != nil {
		return err
	}
	fmt.Println("passed")
	_, err := io.Copy(io.Discard, os.Stdin)
	return err
}

func randomizedHellos(count int, mode string) error {
	shadowTLSv3 := mode != "randomized-hellos"
	weights := utls.DefaultWeights
	weights.TLSVersMax_Set_VersionTLS13 = 1
	weights.FirstKeyShare_Set_CurveP256 = 0
	for n := 0; n < count; n++ {
		var seed utls.PRNGSeed
		copy(seed[:], bytes.Repeat([]byte{byte(n)}, len(seed)))
		preset := utls.HelloRandomized
		preset.Seed, preset.Weights = &seed, &weights
		config := &utls.Config{ServerName: "localhost"}
		if shadowTLSv3 {
			switch n % 4 {
			case 0:
				config.NextProtos = []string{"h2", "http/1.1"}
			case 1:
				config.NextProtos = []string{"http/1.1"}
			case 3:
				config.NextProtos = []string{"h2"}
			}
		} else if n%2 != 0 {
			config.NextProtos = []string{"http/1.1"}
		}
		var hello []byte
		var err error
		if shadowTLSv3 {
			hello, err = captureShadowTLSv3Hello(preset, config, mode == "shadowtls-v3-randomized-retries", n%3)
		} else {
			client := utls.UClient(nil, config, preset)
			if err = client.BuildHandshakeState(); err == nil {
				hello = client.HandshakeState.Hello.Raw
			}
		}
		if err != nil {
			return fmt.Errorf("seed %d: %w", n, err)
		}
		normalizeRandomizedHello(hello)
		fmt.Printf("%d %x\n", n, sha256.Sum256(hello))
	}
	return nil
}

func captureShadowTLSv3Hello(preset utls.ClientHelloID, config *utls.Config, retry bool, retryMode int) ([]byte, error) {
	config.MinVersion = utls.VersionTLS12
	// The session bytes are normalized; installing the callback selects the
	// standard serializer that the ShadowTLS v3 client uses before signing.
	config.SessionIDGenerator = func(_, _ []byte) error { return nil }
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err
	}
	client := utls.UClient(local, config, preset)
	if len(config.NextProtos) == 1 && config.NextProtos[0] == "http/1.1" {
		if err := tlsC.BuildWebsocketHandshakeState(client, config); err != nil {
			return nil, err
		}
	}
	finished := make(chan error, 1)
	go func() {
		finished <- client.Handshake()
		_ = local.Close()
	}()
	first, err := readProbeTLSRecord(peer, 22)
	if err != nil || !retry {
		return first, err
	}
	second, err := captureRetryHello(peer, first, retryMode)
	if err != nil {
		return nil, err
	}
	if err := <-finished; err == nil || !strings.Contains(err.Error(), "server did not echo the legacy session ID") {
		return nil, fmt.Errorf("unexpected retry result: %v", err)
	}
	return second, nil
}

func readProbeTLSRecord(peer net.Conn, kind byte) ([]byte, error) {
	var record [5]byte
	if _, err := io.ReadFull(peer, record[:]); err != nil {
		return nil, err
	}
	if record[0] != kind {
		return nil, fmt.Errorf("unexpected TLS record: %x", record)
	}
	hello := make([]byte, binary.BigEndian.Uint16(record[3:]))
	_, err := io.ReadFull(peer, hello)
	return hello, err
}

func captureRetryHello(peer net.Conn, first []byte, retryMode int) ([]byte, error) {
	retryRandom, _ := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	suite := first[73:75]
	retryExtensions := []byte{0, 43, 0, 2, 3, 4} // TLS 1.3
	curve, group := ecdh.P384(), byte(24)
	if retryMode == 2 {
		curve, group = ecdh.X25519(), 29
	} else {
		retryExtensions = append(retryExtensions, 0, 51, 0, 2, 0, group)
	}
	if retryMode != 0 {
		retryExtensions = append(retryExtensions, 0, 44, 0, 5, 0, 3, 't', 'l', 's')
	}
	if err := writeProbeServerHello(peer, retryRandom, first[39:71], suite, retryExtensions); err != nil {
		return nil, err
	}
	ccs, err := readProbeTLSRecord(peer, 20)
	if err != nil || !bytes.Equal(ccs, []byte{1}) {
		return nil, fmt.Errorf("unexpected retry CCS: %x (%v)", ccs, err)
	}
	second, err := readProbeTLSRecord(peer, 22)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first[6:38], second[6:38]) || bytes.Equal(first[39:71], second[39:71]) {
		return nil, fmt.Errorf("unexpected retry random or session ID")
	}
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	share := key.PublicKey().Bytes()
	serverExtensions := []byte{0, 43, 0, 2, 3, 4, 0, 51, 0, byte(4 + len(share)), 0, group, 0, byte(len(share))}
	serverExtensions = append(serverExtensions, share...)
	if err := writeProbeServerHello(peer, make([]byte, 32), second[39:71], suite, serverExtensions); err != nil {
		return nil, err
	}
	alert, err := readProbeTLSRecord(peer, 21)
	if err != nil || !bytes.Equal(alert, []byte{2, 47}) {
		return nil, fmt.Errorf("unexpected retry alert: %x (%v)", alert, err)
	}
	return second, nil
}

func writeProbeServerHello(peer net.Conn, random, session, suite, extensions []byte) error {
	message := []byte{2, 0, 0, 0, 3, 3}
	message = append(message, random...)
	message = append(message, byte(len(session)))
	message = append(message, session...)
	message = append(message, suite...)
	message = append(message, 0)
	message = binary.BigEndian.AppendUint16(message, uint16(len(extensions)))
	message = append(message, extensions...)
	binary.BigEndian.PutUint16(message[2:4], uint16(len(message)-4))
	record := binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(message)))
	_, err := peer.Write(append(record, message...))
	return err
}

func normalizeRandomizedHello(hello []byte) {
	clear(hello[6:38])
	offset := 39 + int(hello[38])
	clear(hello[39:offset])
	offset += 2 + int(binary.BigEndian.Uint16(hello[offset:]))
	offset += 1 + int(hello[offset])
	extensions := hello[offset+2:]
	for len(extensions) > 0 {
		kind := binary.BigEndian.Uint16(extensions)
		end := 4 + int(binary.BigEndian.Uint16(extensions[2:]))
		if kind == 51 {
			shares := extensions[6:end]
			for len(shares) > 0 {
				end := 4 + int(binary.BigEndian.Uint16(shares[2:]))
				clear(shares[4:end])
				shares = shares[end:]
			}
		}
		if kind == 44 {
			// uTLS inserts the retry cookie at a random position in the extension list.
			cookie := bytes.Clone(extensions[:end])
			copy(extensions, extensions[end:])
			copy(extensions[len(extensions)-end:], cookie)
			extensions = extensions[:len(extensions)-end]
			continue
		}
		extensions = extensions[end:]
	}
}

func serveEnrollment(ctx context.Context, listener net.Listener, key string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if err := tlsmirror.ServeEnrollmentControlConnection(ctx, conn, key); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		}()
	}
}

func traffic(role byte) []byte {
	body := make([]byte, 128*1024)
	for i := range body {
		body[i] = role + byte(i^(i>>8)^(i>>16))
	}
	return body
}

func serveCover(profile string, clientAuth []string, reportHandshake bool) error {
	cbcSuite, rsaCertificate := cbcCoverSuite(profile)
	rsaSuite := rsaCoverSuite(profile)
	legacyVersion, legacySuite := legacyCoverSuite(profile)
	switch legacySuite {
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		rsaSuite = legacySuite
	case tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
		rsaCertificate = true
	}
	certificateCurves := map[string]elliptic.Curve{
		"tls12-ecdsa-sha512-p256":   elliptic.P256(),
		"tls12-ecdsa-sha512-p384":   elliptic.P384(),
		"tls12-ecdsa-sha512-p521":   elliptic.P521(),
		"tls10-ecdhe-ecdsa256-p384": elliptic.P384(),
		"tls11-ecdhe-ecdsa256-p384": elliptic.P384(),
		"tls10-ecdhe-ecdsa-p521":    elliptic.P521(),
		"tls11-ecdhe-ecdsa-p521":    elliptic.P521(),
	}
	certificateCurve := certificateCurves[profile]
	sha512Signature := strings.HasPrefix(profile, "tls12-ecdsa-sha512-")
	var key crypto.Signer
	var err error
	if rsaCertificate || rsaSuite != 0 {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else if certificateCurve != nil {
		key, err = ecdsa.GenerateKey(certificateCurve, rand.Reader)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return err
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if rsaSuite != 0 {
		cert.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	issuer, signer := cert, key
	var caDER []byte
	if profile == "ca" {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		issuer = &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "Mahoro TLSMirror test CA"},
			NotBefore:             cert.NotBefore,
			NotAfter:              cert.NotAfter,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		caDER, err = x509.CreateCertificate(rand.Reader, issuer, issuer, signer.Public(), signer)
		if err != nil {
			return err
		}
	}
	certDER, err := x509.CreateCertificate(rand.Reader, cert, issuer, key.Public(), signer)
	if err != nil {
		return err
	}
	chain := [][]byte{certDER}
	trust := certDER
	if caDER != nil {
		chain = append(chain, caDER)
		trust = caDER
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	if len(clientAuth) != 0 {
		if len(clientAuth) != 2 {
			return fmt.Errorf("cover client authentication requires MODE CA_FILE")
		}
		switch clientAuth[0] {
		case "require-client-cert":
			config.ClientAuth = tls.RequireAndVerifyClientCert
		case "verify-client-cert-if-given":
			config.ClientAuth = tls.VerifyClientCertIfGiven
		default:
			return fmt.Errorf("invalid client authentication mode %q", clientAuth[0])
		}
		ca, err := os.ReadFile(clientAuth[1])
		if err != nil {
			return err
		}
		config.ClientCAs = x509.NewCertPool()
		if !config.ClientCAs.AppendCertsFromPEM(ca) {
			return fmt.Errorf("invalid client CA certificate")
		}
	}
	if sha512Signature {
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		config.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
		config.Certificates[0].SupportedSignatureAlgorithms = []tls.SignatureScheme{tls.ECDSAWithP521AndSHA512}
	}
	if profile == "tls12" || profile == "traffic-h1-tls12" || profile == "traffic-h1-tls12-chacha" {
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
		config.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
		if profile == "traffic-h1-tls12-chacha" {
			config.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
		}
	}
	httpProfile := profile
	if cbcSuite != 0 || rsaSuite != 0 {
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
		config.CipherSuites = []uint16{cbcSuite}
		if rsaSuite != 0 {
			config.CipherSuites[0] = rsaSuite
		}
		httpProfile = "traffic-h1"
		config.NextProtos = []string{"http/1.1"}
	}
	if legacyVersion != 0 {
		config.MinVersion, config.MaxVersion = legacyVersion, legacyVersion
		config.CipherSuites = []uint16{legacySuite}
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
		httpProfile = "traffic-h1"
		config.NextProtos = []string{"http/1.1"}
	}
	switch profile {
	case "p256":
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	case "p384":
		config.CurvePreferences = []tls.CurveID{tls.CurveP384}
	case "tls12-cbc-ecdsa128-p256":
		config.CurvePreferences = []tls.CurveID{tls.CurveP256}
	case "tls12-cbc-ecdsa128-p384":
		config.CurvePreferences = []tls.CurveID{tls.CurveP384}
	case "p521", "tls12-cbc-ecdsa128-p521":
		config.CurvePreferences = []tls.CurveID{tls.CurveP521}
	case "mlkem":
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case "x25519":
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	case "traffic-h1":
		config.NextProtos = []string{"http/1.1"}
	case "traffic-h1-tls12", "traffic-h1-tls12-chacha":
		httpProfile = "traffic-h1"
		config.NextProtos = []string{"http/1.1"}
	case "traffic-h1-tls12-randomized":
		httpProfile = "traffic-h1"
		config.NextProtos = []string{"http/1.1"}
		config.MinVersion, config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		config.CipherSuites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		}
	case "traffic-h2":
		config.NextProtos = []string{"h2"}
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Println(listener.Addr())
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trust})
	fmt.Println(base64.StdEncoding.EncodeToString(certPEM))
	if !reportHandshake && (httpProfile == "traffic-h1" || httpProfile == "traffic-h2") {
		server := coverHTTPServer(httpProfile)
		defer server.Close()
		go func() { _ = server.Serve(listener) }()
		_, err = io.Copy(io.Discard, os.Stdin)
		return err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if reportHandshake {
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					fmt.Println(conn.(*tls.Conn).Handshake())
					return
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}

func legacyCoverSuite(profile string) (version, suite uint16) {
	switch {
	case strings.HasPrefix(profile, "tls12-"):
		version = tls.VersionTLS12
	case strings.HasPrefix(profile, "tls11-"):
		version = tls.VersionTLS11
	case strings.HasPrefix(profile, "tls10-"):
		version = tls.VersionTLS10
	default:
		return
	}
	switch profile[6:] {
	case "rc4-rsa":
		return version, tls.TLS_RSA_WITH_RC4_128_SHA
	case "rc4-ecdhe-rsa":
		return version, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA
	case "rc4-ecdhe-ecdsa":
		return version, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
	case "3des-rsa":
		return version, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA
	case "3des-ecdhe-rsa":
		return version, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
	case "ecdhe-rsa":
		return version, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	case "ecdhe-rsa256":
		return version, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	case "ecdhe-ecdsa", "ecdhe-ecdsa-p521":
		return version, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	case "ecdhe-ecdsa256-p384":
		return version, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
	case "rsa":
		return version, tls.TLS_RSA_WITH_AES_128_CBC_SHA
	case "rsa256":
		return version, tls.TLS_RSA_WITH_AES_256_CBC_SHA
	default:
		return 0, 0
	}
}

func rsaCoverSuite(profile string) uint16 {
	name, ok := strings.CutPrefix(profile, "tls12-static-rsa-")
	if !ok {
		return 0
	}
	switch name {
	case "gcm128", "gcm128-http":
		return tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	case "gcm256":
		return tls.TLS_RSA_WITH_AES_256_GCM_SHA384
	case "cbc128":
		return tls.TLS_RSA_WITH_AES_128_CBC_SHA
	case "cbc256":
		return tls.TLS_RSA_WITH_AES_256_CBC_SHA
	case "cbc128-sha256":
		return tls.TLS_RSA_WITH_AES_128_CBC_SHA256
	default:
		return 0
	}
}

func cbcCoverSuite(profile string) (suite uint16, rsaCertificate bool) {
	switch profile {
	case "tls12-cbc-ecdsa128", "tls12-cbc-ecdsa128-p256", "tls12-cbc-ecdsa128-p384", "tls12-cbc-ecdsa128-p521":
		return tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, false
	case "tls12-cbc-ecdsa256":
		return tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, false
	case "tls12-cbc-rsa128":
		return tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, true
	case "tls12-cbc-rsa256":
		return tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, true
	case "tls12-cbc-ecdsa128-sha256":
		return tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, false
	case "tls12-cbc-rsa128-sha256":
		return tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, true
	default:
		return 0, false
	}
}

func coverHTTPServer(profile string) *http.Server {
	type event struct {
		Kind, Connection, Method, Path, Host, Protocol, Agent, ConnectionHeader string
		Values                                                                  []string
		Nanoseconds                                                             int64
	}
	emit := func(entry event) {
		entry.Nanoseconds = time.Now().UnixNano()
		if data, err := json.Marshal(entry); err == nil {
			fmt.Println(string(data))
		}
	}
	var waiting sync.Map
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := event{
			Kind: "request", Connection: r.RemoteAddr, Method: r.Method,
			Path: r.RequestURI, Host: r.Host, Protocol: r.Proto, Agent: r.UserAgent(),
			Values: r.Header.Values("X-TLSMirror-Probe"), ConnectionHeader: r.Header.Get("Connection"),
		}
		emit(entry)
		block := r.Header.Get("X-Delay-Body") == "next-request"
		var next chan struct{}
		if block {
			next = make(chan struct{})
			waiting.Store(r.RemoteAddr, next)
			defer waiting.Delete(r.RemoteAddr)
		}
		if r.URL.Path == "/next" {
			if earlier, ok := waiting.LoadAndDelete(r.RemoteAddr); ok {
				close(earlier.(chan struct{}))
			}
		}
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if block {
			select {
			case <-next:
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
			}
		} else if r.URL.Path == "/prime?value=%" {
			time.Sleep(30 * time.Millisecond)
		}
		_, _ = w.Write([]byte("body"))
		entry.Kind = "body"
		emit(entry)
	})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(profile == "traffic-h1")
	protocols.SetHTTP2(profile == "traffic-h2")
	protocols.SetUnencryptedHTTP2(profile == "traffic-h2")
	return &http.Server{Handler: handler, Protocols: protocols}
}
