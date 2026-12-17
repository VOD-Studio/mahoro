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
)

func TestMahoroMieruRouteRefusal(t *testing.T) {
	peer := os.Getenv("MAHORO_MIERU_ROUTE_REFUSAL_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_ROUTE_REFUSAL_PEER must point to the Rust session_refusal example")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	first, second, blocked := mahoroRefusalListener(t), mahoroRefusalListener(t), mahoroRefusalListener(t)
	addresses := [3]*net.TCPAddr{first.Addr().(*net.TCPAddr), second.Addr().(*net.TCPAddr), blocked.Addr().(*net.TCPAddr)}
	echoed := make(chan error, 3)
	go mahoroRefusalEcho(first, "first", 1, echoed)
	go mahoroRefusalEcho(second, "second", 2, echoed)
	cmd := exec.CommandContext(ctx, peer, strconv.Itoa(addresses[0].Port),
		strconv.Itoa(addresses[1].Port), strconv.Itoa(addresses[2].Port))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseInt(strings.TrimSpace(line), 10, 32)
	if err != nil {
		t.Fatal(err)
	}

	a := mahoroMieruSessionClient(t, int32(port), mahoroSessionUser{"parallel-first", "first-fixture-password"})
	b := mahoroMieruSessionClient(t, int32(port), mahoroSessionUser{"parallel-second", "second-fixture-password"})
	defer a.Stop()
	defer b.Stop()
	open := func(client Client, address net.Addr, greeting string) net.Conn {
		t.Helper()
		stream, err := client.DialContext(ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stream.Close() })
		mahoroRefusalRead(t, stream, []byte(greeting))
		return stream
	}
	firstFlow := open(a, addresses[0], "first")
	secondFlow := open(b, addresses[1], "second")
	mahoroRefusalRoundTrip(t, firstFlow, "a-before\x00")
	mahoroRefusalRoundTrip(t, secondFlow, "b-before\xff")

	refused, err := b.DialContext(ctx, addresses[2])
	if err != nil {
		t.Fatalf("expected synthetic SOCKS success before refusal: %v", err)
	}
	defer refused.Close()
	if err := refused.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var extra [1]byte
	if n, err := refused.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("refused route expected clean EOF, read %d bytes, %v", n, err)
	}
	mahoroRefusalRoundTrip(t, firstFlow, "a-after\x80")
	mahoroRefusalRoundTrip(t, secondFlow, "b-after\x01")
	reopened := open(b, addresses[1], "second")
	mahoroRefusalRoundTrip(t, reopened, "b-reopened\xff")

	for _, stream := range []net.Conn{reopened, firstFlow, secondFlow} {
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		select {
		case err := <-echoed:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func mahoroRefusalListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return listener
}

func mahoroRefusalRoundTrip(t *testing.T, stream net.Conn, tag string) {
	t.Helper()
	data := bytes.Repeat([]byte(tag), 2048)
	if n, err := stream.Write(data); err != nil || n != len(data) {
		t.Fatalf("application write: %d bytes, %v", n, err)
	}
	mahoroRefusalRead(t, stream, data)
}

func mahoroRefusalRead(t *testing.T, stream net.Conn, expected []byte) {
	t.Helper()
	if err := stream.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	mahoroSessionReadExact(t, stream, expected)
}

func mahoroRefusalEcho(listener *net.TCPListener, greeting string, count int, done chan<- error) {
	for i := 0; i < count; i++ {
		conn, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		go func() {
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
				done <- err
				return
			}
			if _, err := io.WriteString(conn, greeting); err != nil {
				done <- err
				return
			}
			_, err := io.Copy(conn, conn)
			done <- err
		}()
	}
}
