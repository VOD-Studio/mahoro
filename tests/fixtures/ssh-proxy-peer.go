// A private SSH server fixture supporting only authenticated loopback TCP forwarding.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"

	"github.com/metacubex/ssh"
)

type directRequest struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

type server struct {
	target  string
	keys    *ssh.ServerConfig
	events  *json.Encoder
	eventMu sync.Mutex
	peers   sync.Map
	next    atomic.Uint64
}

func (s *server) emit(event string, id uint64, extras ...any) {
	payload := map[string]any{"event": event, "id": id}
	for i := 0; i < len(extras); i += 2 {
		payload[extras[i].(string)] = extras[i+1]
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if err := s.events.Encode(payload); err != nil {
		log.Fatal(err)
	}
}

func (s *server) serve(raw net.Conn) {
	defer raw.Close()
	id := s.next.Add(1)
	s.emit("transport", id)
	client, channels, requests, err := ssh.NewServerConn(raw, s.keys)
	if err != nil {
		s.emit("handshake-ended", id)
		return
	}
	defer client.Close()
	s.peers.Store(id, raw)
	defer func() {
		s.peers.Delete(id)
		s.emit("closed", id)
	}()
	s.emit("authenticated", id, "method", client.Permissions.Extensions["method"])
	go ssh.DiscardRequests(requests)
	for offered := range channels {
		var info directRequest
		address := ""
		if offered.ChannelType() == "direct-tcpip" && ssh.Unmarshal(offered.ExtraData(), &info) == nil {
			address = fmt.Sprintf("%s:%d", info.Host, info.Port)
		}
		if address != s.target {
			offered.Reject(ssh.Prohibited, "fixture permits its loopback destination only")
			continue
		}
		go s.forward(id, offered, info)
	}
}

func (s *server) forward(id uint64, offered ssh.NewChannel, info directRequest) {
	peer, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(info.Port)})
	if err != nil {
		offered.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer peer.Close()
	channel, requests, err := offered.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	s.emit("channel", id, "target", info.Host, "port", info.Port, "origin", info.OriginHost, "origin_port", info.OriginPort)
	go ssh.DiscardRequests(requests)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(peer, channel)
		_ = peer.CloseWrite()
	}()
	_, _ = io.Copy(channel, peer)
	_ = channel.CloseWrite()
	_ = channel.Close()
	<-done
}

func main() {
	identity := flag.String("host", "", "fixture host key file")
	alternate := flag.String("other-host", "", "optional second host key file")
	authorized := flag.String("user-key", "", "fixture user public key file")
	target := flag.String("target", "", "only allowed loopback address")
	flag.Parse()
	public, err := os.ReadFile(*authorized)
	if err != nil {
		log.Fatal(err)
	}
	userKey, _, _, _, err := ssh.ParseAuthorizedKey(public)
	if err != nil {
		log.Fatal(err)
	}
	host, _, err := net.SplitHostPort(*target)
	if err != nil || host != "127.0.0.1" {
		log.Fatal("fixture only accepts IPv4 loopback")
	}
	s := &server{target: *target, events: json.NewEncoder(os.Stdout)}
	s.keys = &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.emit("password", 0, "user", c.User())
			if c.User() == "fixture" && bytes.Equal(p, []byte("fixture-password")) {
				return &ssh.Permissions{Extensions: map[string]string{"method": "password"}}, nil
			}
			return nil, fmt.Errorf("fixture password mismatch")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.emit("public-key", 0, "user", c.User())
			if c.User() == "fixture" && bytes.Equal(key.Marshal(), userKey.Marshal()) {
				return &ssh.Permissions{Extensions: map[string]string{"method": "public-key"}}, nil
			}
			return nil, fmt.Errorf("fixture public key mismatch")
		},
	}
	identities := []string{*identity}
	if *alternate != "" {
		identities = append(identities, *alternate)
	}
	for _, identity := range identities {
		private, err := os.ReadFile(identity)
		if err != nil {
			log.Fatal(err)
		}
		hostKey, err := ssh.ParsePrivateKey(private)
		if err != nil {
			log.Fatal(err)
		}
		s.keys.AddHostKey(hostKey)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	s.emit("ready", 0, "address", listener.Addr().String())
	go func() {
		input := bufio.NewScanner(os.Stdin)
		for input.Scan() {
			if input.Text() == "close" {
				s.peers.Range(func(_, value any) bool { _ = value.(net.Conn).Close(); return true })
			}
		}
	}()
	for {
		raw, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go s.serve(raw)
	}
}
