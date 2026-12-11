// The probe speaks TLS as a client to confirm that the server accepted ECH.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func run() error {
	port := flag.Int("port", 0, "controller listener port")
	config := flag.String("ech", "", "base64 ECHConfigList")
	serverName := flag.String("name", "", "TLS server name")
	root := flag.String("ca", "", "PEM root certificates")
	client := flag.String("client", "", "PEM client certificate")
	key := flag.String("key", "", "PEM client private key")
	bearer := flag.String("bearer", "", "HTTP bearer token")
	path := flag.String("path", "/configs", "HTTP request path")
	http2 := flag.Bool("h2", false, "offer HTTP/2")
	proxyTarget := flag.String("proxy-target", "", "absolute URL for a forward proxy request")
	proxyAuth := flag.String("proxy-auth", "", "forward proxy credentials")
	socksTarget := flag.Int("socks-target", 0, "SOCKS5 loopback target port")
	socksUDP := flag.Bool("socks-udp", false, "relay one datagram through SOCKS5")
	flag.Parse()

	pem, err := os.ReadFile(*root)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid TLS root bundle")
	}
	settings := &tls.Config{ServerName: *serverName, RootCAs: roots, MinVersion: tls.VersionTLS12}
	if *config != "" {
		settings.EncryptedClientHelloConfigList, err = base64.StdEncoding.DecodeString(*config)
		if err != nil {
			return err
		}
		settings.MinVersion = tls.VersionTLS13
	}
	if *client != "" {
		certificate, err := tls.LoadX509KeyPair(*client, *key)
		if err != nil {
			return err
		}
		settings.Certificates = []tls.Certificate{certificate}
	}
	encode := json.NewEncoder(os.Stdout)
	if *socksTarget != 0 {
		return checkSocks(encode, settings, *port, *socksTarget, *proxyAuth, *socksUDP)
	}
	if *proxyTarget != "" {
		return checkProxy(encode, settings, *port, *proxyTarget, *proxyAuth)
	}
	transport := &http.Transport{TLSClientConfig: settings, ForceAttemptHTTP2: *http2}
	defer transport.CloseIdleConnections()
	clientHTTP := http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d%s", *port, *path), nil)
	if err != nil {
		return err
	}
	if *bearer != "" {
		req.Header.Set("Authorization", "Bearer "+*bearer)
	}
	response, err := clientHTTP.Do(req)
	if err != nil {
		return encodeConnectionError(encode, err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		return err
	}
	return encode.Encode(map[string]any{
		"status": response.StatusCode, "ech": response.TLS.ECHAccepted, "protocol": response.Proto,
		"cert": fmt.Sprintf("%x", sha256.Sum256(response.TLS.PeerCertificates[0].Raw)),
	})
}

func checkSocks(encode *json.Encoder, settings *tls.Config, port, target int, auth string, udp bool) error {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), settings,
	)
	if err != nil {
		return encodeConnectionError(encode, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}

	state := conn.ConnectionState()
	reply := map[string]any{
		"ech": state.ECHAccepted, "cert": fmt.Sprintf("%x", sha256.Sum256(state.PeerCertificates[0].Raw)),
		"alpn": state.NegotiatedProtocol,
	}
	methods := []byte{5, 1, 0}
	if auth != "" {
		methods = []byte{5, 2, 0, 2}
	}
	if _, err := conn.Write(methods); err != nil {
		return encodeConnectionError(encode, err)
	}
	var result [2]byte
	if _, err := io.ReadFull(conn, result[:]); err != nil {
		return encodeConnectionError(encode, err)
	}
	if result != [2]byte{5, 2} {
		return fmt.Errorf("unexpected SOCKS5 authentication method %x", result)
	}
	if auth == "" {
		reply["status"] = "auth-required"
		return encode.Encode(reply)
	}
	user, password, ok := strings.Cut(auth, ":")
	if !ok || len(user) > 255 || len(password) > 255 {
		return errors.New("expected SOCKS5 username and password")
	}
	credentials := append([]byte{1, byte(len(user))}, user...)
	credentials = append(append(credentials, byte(len(password))), password...)
	if _, err := conn.Write(credentials); err != nil {
		return encodeConnectionError(encode, err)
	}
	if _, err := io.ReadFull(conn, result[:]); err != nil {
		return encodeConnectionError(encode, err)
	}
	if result != [2]byte{1, 0} {
		reply["status"] = "auth-rejected"
		return encode.Encode(reply)
	}

	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target)}
	if udp {
		request = []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	}
	if _, err := conn.Write(request); err != nil {
		return encodeConnectionError(encode, err)
	}
	var connected [10]byte
	if _, err := io.ReadFull(conn, connected[:]); err != nil {
		return encodeConnectionError(encode, err)
	}
	if connected != [10]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)} {
		return fmt.Errorf("unexpected SOCKS5 connect reply %x", connected)
	}
	payload := []byte("named listener forwarded over ECH\n")
	body := make([]byte, len(payload))
	if udp {
		body, err = relayUDP(port, target, payload)
	} else {
		if _, err = conn.Write(payload); err == nil {
			_, err = io.ReadFull(conn, body)
		}
	}
	if err != nil {
		return err
	}
	reply["status"] = "ok"
	reply["body"] = string(body)
	return encode.Encode(reply)
}

func relayUDP(port, target int, payload []byte) ([]byte, error) {
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	conn, err := net.DialUDP("udp4", nil, peer)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err
	}
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target)}
	if _, err := conn.Write(append(header, payload...)); err != nil {
		return nil, err
	}
	reply := make([]byte, len(header)+len(payload)+1)
	length, err := conn.Read(reply)
	if err != nil {
		return nil, err
	}
	if length < len(header) || !bytes.Equal(reply[:len(header)], header) {
		return nil, fmt.Errorf("unexpected SOCKS5 UDP reply %x", reply[:length])
	}
	return reply[len(header):length], nil
}

func checkProxy(encode *json.Encoder, settings *tls.Config, port int, target, auth string) error {
	settings.NextProtos = []string{"http/1.1"}
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), settings,
	)
	if err != nil {
		return encodeConnectionError(encode, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return err
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	if err := req.WriteProxy(conn); err != nil {
		return encodeConnectionError(encode, err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return encodeConnectionError(encode, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	state := conn.ConnectionState()
	return encode.Encode(map[string]any{
		"status": response.StatusCode, "ech": state.ECHAccepted, "protocol": response.Proto,
		"cert": fmt.Sprintf("%x", sha256.Sum256(state.PeerCertificates[0].Raw)),
		"alpn": state.NegotiatedProtocol, "body": string(body),
	})
}

func encodeConnectionError(encode *json.Encoder, err error) error {
	var rejected *tls.ECHRejectionError
	if errors.As(err, &rejected) {
		return encode.Encode(map[string]any{
			"rejected": true, "retry_bytes": len(rejected.RetryConfigList),
		})
	}
	return encode.Encode(map[string]string{"tls_error": err.Error()})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
