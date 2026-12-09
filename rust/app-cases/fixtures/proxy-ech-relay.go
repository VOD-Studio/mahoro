// Terminates ECH and relays bytes to a local proxy only after ECH is accepted.
package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/hpke"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/tls"
	"golang.org/x/crypto/cryptobyte"
)

var (
	events = json.NewEncoder(os.Stdout)
	lock   sync.Mutex
)

func emit(value map[string]any) {
	lock.Lock()
	defer lock.Unlock()
	if err := events.Encode(value); err != nil {
		log.Fatal(err)
	}
}

func handle(front net.Conn, config *tls.Config, keys []tls.EncryptedClientHelloKey, destination string, secureBackend bool) {
	defer front.Close()
	config = config.Clone()
	var publicName string
	config.GetEncryptedClientHelloKeys = func(hello *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
		if publicName == "" {
			publicName = hello.ServerName
		}
		return keys, nil
	}

	client := tls.Server(front, config)
	client.SetDeadline(time.Now().Add(6 * time.Second))
	if err := client.Handshake(); err != nil {
		emit(map[string]any{"event": "handshake", "outer": publicName, "accepted": false, "error": err.Error()})
		return
	}
	state := client.ConnectionState()
	emit(map[string]any{
		"event": "handshake", "outer": publicName, "inner": state.ServerName,
		"accepted": state.ECHAccepted, "version": state.Version,
	})
	if !state.ECHAccepted {
		return
	}

	backend, err := net.DialTimeout("tcp4", destination, 3*time.Second)
	if err != nil {
		log.Println(err)
		return
	}
	defer backend.Close()
	if secureBackend {
		backend = tls.Client(backend, &tls.Config{InsecureSkipVerify: true})
	}
	go func() {
		io.Copy(backend, client)
		if writer, ok := backend.(interface{ CloseWrite() error }); ok {
			writer.CloseWrite()
		}
	}()
	io.Copy(client, backend)
}

func main() {
	if os.Args[1] == "generate-hybrid" {
		generateHybrid(os.Args[2])
		return
	}
	pair, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	raw, err := os.ReadFile(os.Args[4])
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "ECH KEYS" {
		log.Fatal("invalid ECH keys")
	}
	keys, err := ech.UnmarshalECHKeys(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	if len(os.Args) > 6 {
		switch os.Args[6] {
		case "p256":
			config.CurvePreferences = []tls.CurveID{tls.CurveP256}
		case "p384":
			config.CurvePreferences = []tls.CurveID{tls.CurveP384}
		}
	}

	emit(map[string]any{"event": "ready", "port": listener.Addr().(*net.TCPAddr).Port})
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handle(conn, config, keys, os.Args[1], os.Args[5] == "tls")
	}
}

func generateHybrid(publicName string) {
	privateKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	secret, err := privateKey.Bytes()
	if err != nil {
		log.Fatal(err)
	}
	config := cryptobyte.NewBuilder(nil)
	config.AddUint16(0xfe0d)
	config.AddUint16LengthPrefixed(func(contents *cryptobyte.Builder) {
		contents.AddUint8(7)
		contents.AddUint16(0x647a) // ML-KEM-768/X25519
		contents.AddUint16LengthPrefixed(func(key *cryptobyte.Builder) {
			key.AddBytes(privateKey.PublicKey().Bytes())
		})
		contents.AddUint16LengthPrefixed(func(suite *cryptobyte.Builder) {
			suite.AddUint16(0x0010) // SHAKE128
			suite.AddUint16(0x0003) // ChaCha20-Poly1305
		})
		contents.AddUint8(0)
		contents.AddUint8LengthPrefixed(func(name *cryptobyte.Builder) {
			name.AddBytes([]byte(publicName))
		})
		contents.AddUint16(0)
	})
	raw := config.BytesOrPanic()
	list := cryptobyte.NewBuilder(nil)
	list.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) { list.AddBytes(raw) })
	key := cryptobyte.NewBuilder(nil)
	key.AddUint16LengthPrefixed(func(key *cryptobyte.Builder) { key.AddBytes(secret) })
	key.AddUint16LengthPrefixed(func(key *cryptobyte.Builder) { key.AddBytes(raw) })
	pair := pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: key.BytesOrPanic()})
	emit(map[string]any{"config": base64.StdEncoding.EncodeToString(list.BytesOrPanic()), "key": string(pair)})
}
