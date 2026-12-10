// The probe speaks TLS as a client to confirm that the server accepted ECH.
package main

import (
	"bufio"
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
