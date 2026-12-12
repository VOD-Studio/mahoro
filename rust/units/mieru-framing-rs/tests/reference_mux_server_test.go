// Added to an isolated copy of the pinned Mieru protocol package for this test.
package protocol

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/pkg/cipher"
)

func TestMahoroMieruTCPMuxServer(t *testing.T) {
	peer := os.Getenv("MAHORO_MIERU_MUX_PEER")
	if peer == "" {
		t.Fatal("MAHORO_MIERU_MUX_PEER must point to the Rust session_mux_server example")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	echoDone := make(chan error, 3)
	var targets [3]*net.TCPAddr
	var ports []string
	for i, name := range []string{"A", "B", "C"} {
		target := mahoroMuxEcho(t, name, i == 2, deadline, echoDone)
		targets[i] = target
		ports = append(ports, strconv.Itoa(target.Port))
	}
	cmd := exec.CommandContext(ctx, peer, ports...)
	cmd.Stderr = os.Stderr
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	dialer := new(net.Dialer)
	socket, err := dialer.DialContext(ctx, "tcp4", "127.0.0.1:"+strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	const user, password = "mux-fixture", "fixture-password"
	block, err := cipher.BlockCipherFromPassword(cipher.HashPassword([]byte(password), []byte(user)), false)
	if err != nil {
		t.Fatal(err)
	}
	block.SetBlockContext(cipher.BlockContext{UserName: user})
	client := &StreamUnderlay{
		baseUnderlay: *newBaseUnderlay(true, 1400, nil), conn: socket, block: block,
		sessionCleanTicker: time.NewTicker(sessionCleanInterval),
	}
	defer client.Close()
	go func() { _ = client.RunEventLoop(ctx) }()

	a := mahoroMuxBeginConnect(t, client, mahoroMuxA, targets[0])
	b := mahoroMuxBeginConnect(t, client, mahoroMuxB, targets[1])
	mahoroMuxFinishConnect(t, a, "A")
	mahoroMuxFinishConnect(t, b, "B")
	dataA, dataB := mahoroMuxPayload(0xa1), mahoroMuxPayload(0xb1)
	mahoroMuxWrite(t, a, dataA)
	mahoroMuxWrite(t, b, dataB)
	mahoroMuxRead(t, a, dataA)
	mahoroMuxRead(t, b, dataB)
	mahoroMuxEchoBytes(t, a, 0xa2)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	mahoroMuxEchoFinished(t, ctx, echoDone)
	mahoroMuxEchoBytes(t, b, 0xb2)

	c := mahoroMuxBeginConnect(t, client, mahoroMuxC, targets[2])
	mahoroMuxFinishConnect(t, c, "C")
	mahoroMuxEchoBytes(t, c, 0xc1)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var empty [1]byte
	if n, err := c.Read(empty[:]); n != 0 || err != io.EOF {
		t.Fatalf("C upstream close: %d, %v", n, err)
	}
	mahoroMuxEchoFinished(t, ctx, echoDone)
	mahoroMuxEchoBytes(t, b, 0xb3)

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	mahoroMuxEchoFinished(t, ctx, echoDone)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func mahoroMuxBeginConnect(t *testing.T, carrier *StreamUnderlay, id uint32, target *net.TCPAddr) *Session {
	t.Helper()
	stream := NewSession(id, true, 1400, nil, nil)
	if err := carrier.AddSession(stream, nil); err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	request := &model.Request{
		Command: constant.Socks5ConnectCmd,
		DstAddr: model.AddrSpec{IP: target.IP, Port: target.Port},
	}
	if err := request.WriteToSocks5(stream); err != nil {
		t.Fatal(err)
	}
	return stream
}

func mahoroMuxFinishConnect(t *testing.T, stream *Session, name string) {
	t.Helper()
	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	var response model.Response
	if err := response.ReadFromSocks5(stream); err != nil {
		t.Fatal(err)
	}
	if response.Reply != constant.Socks5ReplySuccess || !response.BindAddr.IP.Equal(net.IPv4zero) ||
		response.BindAddr.Port != 0 {
		t.Fatalf("application CONNECT reply: %+v", response)
	}
	mahoroMuxRead(t, stream, []byte(name+" greeting"))
}

func mahoroMuxEchoBytes(t *testing.T, stream *Session, marker byte) {
	t.Helper()
	data := mahoroMuxPayload(marker)
	mahoroMuxWrite(t, stream, data)
	mahoroMuxRead(t, stream, data)
}

func mahoroMuxPayload(marker byte) []byte {
	return bytes.Repeat([]byte{marker, 0, 0xff, 0xb7}, 32*1024)
}

func mahoroMuxEcho(t *testing.T, name string, closeAfterEcho bool, deadline time.Time, done chan<- error) *net.TCPAddr {
	t.Helper()
	local, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	if err := local.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := local.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			done <- err
			return
		}
		if _, err := fmt.Fprint(conn, name+" greeting"); err != nil {
			done <- err
			return
		}
		if closeAfterEcho {
			_, err = io.CopyN(conn, conn, 128*1024)
		} else {
			_, err = io.Copy(conn, conn)
		}
		done <- err
	}()
	return local.Addr().(*net.TCPAddr)
}

func mahoroMuxEchoFinished(t *testing.T, ctx context.Context, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
