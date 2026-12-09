// Loopback fixture using the pinned Mihomo AnyTLS session implementation.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/anytls/padding"
	"github.com/metacubex/mihomo/transport/anytls/session"
	M "github.com/metacubex/sing/common/metadata"
)

const password = "mahoro-anytls-fixture"
const custom = "stop=5\n0=9-9\n1=181-181,c,241-241\n2=55-55,c,110-110"

var request = bytes.Repeat([]byte{0x42, 0x19}, 64*1024)
var response = bytes.Repeat([]byte{0xa2, 0x8e}, 64*1024)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func exchange(stream io.ReadWriter, send, want []byte) {
	wrote := make(chan error, 1)
	go func() {
		_, err := stream.Write(send)
		wrote <- err
	}()
	got := make([]byte, len(want))
	_, err := io.ReadFull(stream, got)
	check(err)
	check(<-wrote)
	if !bytes.Equal(got, want) {
		check(errors.New("payload did not match"))
	}
}

func handle(stream *session.Stream) {
	defer stream.Close()
	address, err := M.SocksaddrSerializer.ReadAddrPort(stream)
	check(err)
	if address.Fqdn == "refused.test" {
		check(stream.HandshakeFailure(errors.New("fixture rejected destination")))
		return
	}
	check(stream.HandshakeSuccess())
	exchange(stream, response, request)
}

func serve() {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	fmt.Println(listener.Addr())
	var scheme atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme([]byte(custom), &scheme)
	for _, wantPadding := range []int{30, 9} {
		conn, err := listener.Accept()
		check(err)
		check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
		var auth [34]byte
		_, err = io.ReadFull(conn, auth[:])
		check(err)
		digest := sha256.Sum256([]byte(password))
		length := int(binary.BigEndian.Uint16(auth[32:]))
		if !bytes.Equal(auth[:32], digest[:]) || length != wantPadding {
			check(fmt.Errorf("unexpected authentication padding length %d, wanted %d", length, wantPadding))
		}
		_, err = io.CopyN(io.Discard, conn, int64(length))
		check(err)
		session.NewServerSession(conn, handle, &scheme).Run()
	}
}

func dial(address string, scheme *atomic.Pointer[padding.PaddingFactory]) *session.Session {
	conn, err := net.DialTimeout("tcp4", address, 5*time.Second)
	check(err)
	check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	length := scheme.Load().GenerateRecordPayloadSizes(0)[0]
	auth := make([]byte, 34+length)
	digest := sha256.Sum256([]byte(password))
	copy(auth, digest[:])
	binary.BigEndian.PutUint16(auth[32:], uint16(length))
	_, err = conn.Write(auth)
	check(err)
	carrier := session.NewClientSession(conn, scheme, "mihomo-fixture")
	carrier.Run()
	return carrier
}

func client(address string) {
	var scheme atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &scheme)
	for _, count := range []int{3, 1} {
		carrier := dial(address, &scheme)
		for index := 0; index < count; index++ {
			stream, err := carrier.OpenStream()
			check(err)
			target := "[2001:db8::1]:443"
			if index == 1 {
				target = "refused.test:443"
			}
			check(M.SocksaddrSerializer.WriteAddrPort(stream, M.ParseSocksaddr(target)))
			if index == 1 {
				var one [1]byte
				_, err := stream.Read(one[:])
				if err == nil || err.Error() != "remote: fixture rejected destination" {
					check(fmt.Errorf("unexpected stream refusal: %v", err))
				}
			} else {
				exchange(stream, request, response)
				var one [1]byte
				if n, err := stream.Read(one[:]); n != 0 || !errors.Is(err, net.ErrClosed) {
					check(fmt.Errorf("expected remote stream close, read %d bytes with %v", n, err))
				}
			}
			_ = stream.Close()
		}
		if !bytes.Equal(scheme.Load().RawScheme, []byte(custom)) {
			check(errors.New("client did not retain negotiated padding"))
		}
		check(carrier.Close())
	}
}

func openWatch(address string) {
	var scheme atomic.Pointer[padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &scheme)
	carrier := dial(address, &scheme)
	open := func() *session.Stream {
		stream, err := carrier.OpenStream()
		check(err)
		check(M.SocksaddrSerializer.WriteAddrPort(stream, M.ParseSocksaddr("[2001:db8::1]:443")))
		return stream
	}
	readMarker := func(stream *session.Stream, marker byte) {
		var data [1]byte
		_, err := io.ReadFull(stream, data[:])
		check(err)
		if data[0] != marker {
			check(fmt.Errorf("expected marker %q, received %q", marker, data[0]))
		}
	}
	first := open()
	readMarker(first, '1')
	open()
	readMarker(first, '2')
	third := open()
	readMarker(third, '3')
	check(carrier.Close())
}

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "serve":
		serve()
	case len(os.Args) == 3 && os.Args[1] == "client":
		client(os.Args[2])
	case len(os.Args) == 3 && os.Args[1] == "open-watch":
		openWatch(os.Args[2])
	default:
		check(errors.New("expected serve, client ADDRESS, or open-watch ADDRESS"))
	}
}
