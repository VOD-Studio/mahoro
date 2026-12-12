// Added to an isolated copy of the pinned Mieru client API package for this test.
package client

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

type mahoroSessionUser struct {
	name     string
	password string
}

func TestMahoroMieruConnectSession(t *testing.T) {
	mahoroMieruConnectSessions(t, []mahoroSessionUser{{"loopback-user", "fixture-password"}})
}

func TestMahoroMieruMultiAccountConnectSession(t *testing.T) {
	mahoroMieruConnectSessions(t, []mahoroSessionUser{
		{"loopback-user", "fixture-password"},
		{"second-loopback-user", "fixture-second-password"},
	})
}

func mahoroMieruConnectSessions(t *testing.T, users []mahoroSessionUser) {
	t.Helper()
	peer := os.Getenv("MAHORO_MIERU_SESSION_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_SESSION_PEER must point to the Rust session_listener example")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	sockets := make([]*net.TCPListener, 0, len(users))
	echoPorts := make([]string, 0, len(users))
	for range users {
		socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		if err := socket.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, socket)
		echoPorts = append(echoPorts, strconv.Itoa(socket.Addr().(*net.TCPAddr).Port))
	}
	cmd := exec.CommandContext(ctx, peer, echoPorts...)
	cmd.Stderr = os.Stderr
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			if err := cmd.Wait(); err != nil {
				t.Logf("Rust listener: %v", err)
			}
		}
	}()
	lines := bufio.NewReader(output)
	line, err := lines.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseInt(strings.TrimSpace(line), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	for _, closeUpstream := range []bool{false, true} {
		name := "client-close"
		index := 0
		if closeUpstream {
			name = "upstream-close"
			index = len(users) - 1
		}
		user, socket := users[index], sockets[index]
		if !t.Run(name, func(t *testing.T) {
			mahoroMieruSessionExchange(t, ctx, int32(port), socket, user, closeUpstream, lines)
		}) {
			return
		}
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatal(err)
	}
}

func mahoroMieruSessionClient(t *testing.T, port int32, user mahoroSessionUser) Client {
	t.Helper()
	client := NewClient()
	config := &ClientConfig{
		Profile: &appctlpb.ClientProfile{
			ProfileName:   proto.String("mahoro loopback session"),
			User:          &appctlpb.User{Name: proto.String(user.name), Password: proto.String(user.password)},
			HandshakeMode: appctlpb.HandshakeMode_HANDSHAKE_STANDARD.Enum(),
			Multiplexing:  &appctlpb.MultiplexingConfig{Level: appctlpb.MultiplexingLevel_MULTIPLEXING_OFF.Enum()},
			Servers: []*appctlpb.ServerEndpoint{{
				IpAddress: proto.String("127.0.0.1"),
				PortBindings: []*appctlpb.PortBinding{{
					Port: proto.Int32(port), Protocol: appctlpb.TransportProtocol_TCP.Enum(),
				}},
			}},
		},
	}
	if err := client.Store(config); err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	return client
}

func mahoroMieruSessionExchange(t *testing.T, ctx context.Context, port int32, socket *net.TCPListener, user mahoroSessionUser, closeUpstream bool, listenerOutput *bufio.Reader) {
	t.Helper()
	client := mahoroMieruSessionClient(t, port, user)
	defer client.Stop()
	payload := bytes.Repeat([]byte("0123456789abc\x00\xfe\xff"), 8192)
	greeting := []byte(user.name + " server-first greeting")
	echoDone := make(chan error, 1)
	go func() {
		echoDone <- mahoroSessionEcho(socket, greeting, payload, closeUpstream)
	}()
	stream, err := client.DialContext(ctx, socket.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// Go's Session clears read deadlines after each Read. The fixture's
	// process context and both loopback socket deadlines bound the exchange.
	mahoroSessionReadExact(t, stream, greeting)
	if n, err := stream.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("application write: %d bytes, %v", n, err)
	}
	mahoroSessionReadExact(t, stream, payload)
	if closeUpstream {
		var extra [1]byte
		if n, err := stream.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("client expected clean EOF, read %d bytes, %v", n, err)
		}
	} else if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-echoDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	line, err := listenerOutput.ReadString('\n')
	if err != nil || line != "authenticated "+user.name+" loopback session closed\n" {
		t.Fatalf("unexpected listener completion: %q, %v", line, err)
	}
}

func mahoroSessionReadExact(t *testing.T, stream net.Conn, expected []byte) {
	t.Helper()
	got := make([]byte, len(expected))
	if n, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, expected) {
		t.Fatalf("application comparison failed after %d bytes: %v", n, err)
	}
}

func mahoroSessionEcho(socket *net.TCPListener, greeting, expected []byte, closeUpstream bool) error {
	upstream, err := socket.AcceptTCP()
	if err != nil {
		return err
	}
	defer upstream.Close()
	if err := upstream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := upstream.Write(greeting); err != nil {
		return err
	}
	data := make([]byte, len(expected))
	if _, err := io.ReadFull(upstream, data); err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return errors.New("echo upstream received different bytes")
	}
	if _, err := upstream.Write(data); err != nil {
		return err
	}
	if closeUpstream {
		return upstream.CloseWrite()
	}
	var extra [1]byte
	if n, err := upstream.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("expected clean upstream EOF")
	}
	return nil
}
