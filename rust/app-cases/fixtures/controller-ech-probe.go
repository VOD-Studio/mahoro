// The probe speaks TLS as a client to confirm that the server accepted ECH.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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
	http2 := flag.Bool("h2", false, "offer HTTP/2")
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
	transport := &http.Transport{TLSClientConfig: settings, ForceAttemptHTTP2: *http2}
	defer transport.CloseIdleConnections()
	clientHTTP := http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d/configs", *port), nil)
	if err != nil {
		return err
	}
	if *bearer != "" {
		req.Header.Set("Authorization", "Bearer "+*bearer)
	}
	encode := json.NewEncoder(os.Stdout)
	response, err := clientHTTP.Do(req)
	if err != nil {
		var rejected *tls.ECHRejectionError
		if errors.As(err, &rejected) {
			return encode.Encode(map[string]any{
				"rejected": true, "retry_bytes": len(rejected.RetryConfigList),
			})
		}
		return encode.Encode(map[string]string{"tls_error": err.Error()})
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

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
