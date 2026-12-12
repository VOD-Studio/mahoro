// Use the pinned scratch setup in mieru-inbound-parity_test.go and copy this
// file alongside that test. Run TestMahoroMieruNoWait for each daemon binary
// with MAHORO_MIERU_NAMED_DAEMON set to its absolute path and -timeout 55s.
package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	commonpkg "github.com/enfein/mieru/v3/pkg/common"
	"google.golang.org/protobuf/proto"
)

const (
	noWaitClientFirst = 18101 + iota
	noWaitLargeFirst
	noWaitServerFirst
	noWaitRefusedTCP
	noWaitAcceptedUDP
	noWaitRefusedUDP
)

var noWaitLocal = net.IPv4(127, 0, 0, 1)

func noWaitPayload(port int) []byte {
	switch port {
	case noWaitClientFirst:
		return []byte("TCP bytes before the SOCKS response")
	case noWaitLargeFirst:
		return bytes.Repeat([]byte{0x42, 0, 0xff, 0x7f}, 384)
	case noWaitRefusedTCP:
		return []byte("ordinary refused TCP request")
	case noWaitAcceptedUDP:
		return []byte("first datagram before the SOCKS response")
	case noWaitRefusedUDP:
		return []byte("ordinary refused UDP request")
	default:
		return nil
	}
}

func TestMahoroMieruNoWait(t *testing.T) {
	binary := os.Getenv("MAHORO_MIERU_NAMED_DAEMON")
	if binary == "" {
		t.Fatal("Set MAHORO_MIERU_NAMED_DAEMON to the daemon binary")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	peerPort := namedMieruFreePort(t)
	mux := NewMux(false).SetServerUsers(map[string]*appctlpb.User{
		namedMieruUser: {Name: proto.String(namedMieruUser), Password: proto.String(namedMieruOld)},
	}).SetEndpoints([]UnderlayProperties{NewUnderlayProperties(
		commonpkg.DefaultMTU, commonpkg.StreamTransport,
		&net.TCPAddr{IP: noWaitLocal, Port: peerPort}, commonpkg.NilNetAddr(),
	)})
	if err := mux.Start(); err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	type result struct {
		port int
		err  error
	}
	observed := make(chan result, 32)
	go func() {
		for {
			conn, err := mux.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				port, err := noWaitServe(conn)
				select {
				case observed <- result{port, err}:
				case <-ctx.Done():
				}
			}()
		}
	}()
	verifyPeer := func(port int) {
		t.Helper()
		for {
			select {
			case event := <-observed:
				if event.err != nil {
					t.Fatalf("pinned peer for port %d: %v", event.port, event.err)
				}
				if event.port == port {
					return
				}
				if event.port != noWaitRefusedTCP {
					t.Fatalf("pinned peer handled port %d, expected %d", event.port, port)
				}
			case <-ctx.Done():
				t.Fatalf("no pinned peer result for port %d: %v", port, ctx.Err())
			}
		}
	}

	ctl, mixed := namedMieruFreePort(t), namedMieruFreePort(t)
	for ctl == peerPort {
		ctl = namedMieruFreePort(t)
	}
	for mixed == peerPort || mixed == ctl {
		mixed = namedMieruFreePort(t)
	}
	home := t.TempDir()
	configPath := filepath.Join(home, "config.yaml")
	fallback := filepath.Join(home, "fallback.log")
	config := map[string]any{
		"external-controller": fmt.Sprintf("127.0.0.1:%d", ctl),
		"mixed-port":          mixed,
		"log-level":           "warning",
		"proxies": []map[string]any{{
			"name": "no-wait", "type": "mieru", "server": "127.0.0.1", "port": peerPort,
			"username": namedMieruUser, "password": namedMieruOld, "transport": "TCP", "udp": true,
			"multiplexing": "MULTIPLEXING_OFF", "handshake-mode": "HANDSHAKE_NO_WAIT",
		}},
		"rules": []string{"MATCH,no-wait"},
	}
	namedMieruTestConfig(t, binary, home, configPath, fallback, config, "")
	process := exec.CommandContext(ctx, binary, "-d", home, "-f", configPath)
	process.Env = append(os.Environ(), "RUST_ANYTHING_FALLBACK_LOG="+fallback)
	log, err := os.Create(filepath.Join(home, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	process.Stdout, process.Stderr = log, log
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = process.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(log.Name())
			t.Logf("daemon output:\n%s", data)
		}
	}()
	controller := fmt.Sprintf("http://127.0.0.1:%d", ctl)
	client := &http.Client{Timeout: time.Second}
	namedMieruAwait(t, ctx, func() error {
		return namedMieruHTTP(client, "GET", controller+"/version", nil, nil)
	})
	namedMieruReload(t, client, controller, config)

	for _, port := range []int{noWaitClientFirst, noWaitLargeFirst, noWaitServerFirst, noWaitRefusedTCP} {
		sock := noWaitSocks(t, mixed, constant.Socks5ConnectCmd, port)
		payload := noWaitPayload(port)
		if len(payload) != 0 {
			mahoroMuxWrite(t, sock, payload)
		}
		if port == noWaitRefusedTCP {
			var byteAfterRefusal [1]byte
			n, err := sock.Read(byteAfterRefusal[:])
			var networkErr net.Error
			if n != 0 || err == nil || (errors.As(err, &networkErr) && networkErr.Timeout()) {
				t.Fatalf("ordinary TCP refusal was not propagated: %d bytes, %v", n, err)
			}
		} else {
			mahoroMuxRead(t, sock, append([]byte("accepted:"), payload...))
		}
		_ = sock.Close()
		verifyPeer(port)
	}
	for _, port := range []int{noWaitAcceptedUDP, noWaitRefusedUDP} {
		control := noWaitSocks(t, mixed, constant.Socks5UDPAssociateCmd, 0)
		socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: noWaitLocal, Port: mixed})
		if err != nil {
			t.Fatal(err)
		}
		var header bytes.Buffer
		header.Write([]byte{0, 0, 0})
		target := model.AddrSpec{IP: noWaitLocal, Port: port}
		if err := target.WriteToSocks5(&header); err != nil {
			t.Fatal(err)
		}
		payload := noWaitPayload(port)
		if _, err := socket.Write(append(bytes.Clone(header.Bytes()), payload...)); err != nil {
			t.Fatal(err)
		}
		verifyPeer(port)
		wait := 3 * time.Second
		if port == noWaitRefusedUDP {
			wait = 350 * time.Millisecond
		}
		_ = socket.SetReadDeadline(time.Now().Add(wait))
		var reply [128]byte
		n, err := socket.Read(reply[:])
		if port == noWaitRefusedUDP {
			var networkErr net.Error
			if n != 0 || !errors.As(err, &networkErr) || !networkErr.Timeout() {
				t.Fatalf("ordinary UDP refusal produced bytes: %d, %v", n, err)
			}
		} else if err != nil || !bytes.Equal(reply[:n], append(header.Bytes(), payload...)) {
			t.Fatalf("UDP response after handshake: %q, %v", reply[:n], err)
		}
		_ = control.Close()
		_ = socket.Close()
	}
	if forwarded, _ := os.ReadFile(fallback); len(forwarded) != 0 {
		t.Fatalf("supported no-wait traffic used fallback: %s", forwarded)
	}
}

func noWaitSocks(t *testing.T, mixed int, command byte, target int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", mixed), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	mahoroMuxWrite(t, conn, []byte{5, 1, 0})
	mahoroMuxRead(t, conn, []byte{5, 0})
	request := model.Request{Command: command, DstAddr: model.AddrSpec{IP: noWaitLocal, Port: target}}
	if err := request.WriteToSocks5(conn); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	var response model.Response
	if err := response.ReadFromSocks5(conn); err != nil || response.Reply != constant.Socks5ReplySuccess {
		t.Fatalf("local SOCKS response: %+v, %v", response, err)
	}
	return conn
}

func noWaitServe(conn net.Conn) (int, error) {
	var request model.Request
	if err := request.ReadFromSocks5(conn); err != nil {
		return 0, err
	}
	port := request.DstAddr.Port
	if user := conn.(common.UserContext).UserName(); user != namedMieruUser {
		return port, fmt.Errorf("unexpected authenticated user %q", user)
	}
	if !request.DstAddr.IP.Equal(noWaitLocal) || port < noWaitClientFirst || port > noWaitRefusedUDP {
		return port, fmt.Errorf("unexpected loopback destination %+v", request.DstAddr)
	}
	payload := noWaitPayload(port)
	reply := constant.Socks5ReplySuccess
	if port == noWaitRefusedTCP || port == noWaitRefusedUDP {
		reply = constant.Socks5ReplyConnectionRefused
	}
	bound := model.AddrSpec{IP: net.IPv4zero}
	if port == noWaitAcceptedUDP || port == noWaitRefusedUDP {
		if request.Command != constant.Socks5UDPAssociateCmd {
			return port, fmt.Errorf("expected UDP ASSOCIATE, got %d", request.Command)
		}
		tunnel := common.NewPacketOverStreamTunnel(conn)
		destination, first, err := mahoroReadUDP(tunnel)
		if err != nil || !bytes.Equal(first, payload) || destination.Port != port || !destination.IP.Equal(noWaitLocal) {
			return port, fmt.Errorf("first datagram before reply: target %v, payload %q: %v", destination, first, err)
		}
		if err := model.WriteSocks5Response(conn, reply, bound); err != nil || reply != constant.Socks5ReplySuccess {
			return port, err
		}
		_, err = common.NewUDPAssociateWrapper(tunnel).WriteTo(first, destination)
		return port, err
	}
	if request.Command != constant.Socks5ConnectCmd {
		return port, fmt.Errorf("expected TCP CONNECT, got %d", request.Command)
	}
	first := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, first); err != nil || !bytes.Equal(first, payload) {
		return port, fmt.Errorf("first TCP application bytes before reply: %d bytes, %v", len(first), err)
	}
	if err := model.WriteSocks5Response(conn, reply, bound); err != nil || reply != constant.Socks5ReplySuccess {
		return port, err
	}
	_, err := conn.Write(append([]byte("accepted:"), first...))
	return port, err
}
