// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Exercise the pinned fallback session with a private in-memory peer.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	f "github.com/metacubex/zerotier-go/tcpfallback"
)

func open() (*f.Session, net.Conn) {
	local, peer := net.Pipe()
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	ready := make(chan *f.Session)
	go func() {
		session, err := f.NewSession(local)
		if err != nil {
			panic(err)
		}
		ready <- session
	}()
	hello, err := f.ReadRecord(peer)
	if err != nil || !hello.Hello {
		panic("missing hello")
	}
	return <-ready, peer
}

func main() {
	out := json.NewEncoder(os.Stdout)
	remote := netip.MustParseAddrPort("10.0.0.1:9993")
	for _, size := range []int{0, 1, 16, 17, 28, 1432, 65524, 65525, 65528, 65529} {
		s, peer := open()
		p := make([]byte, size)
		count := 0
		var err error
		for err == nil {
			err = s.Send(remote, p)
			if err == nil {
				count++
			}
		}
		s.Close()
		closed := s.Send(remote, p)
		if closed == nil {
			panic("accepted after close")
		}
		peer.Close()
		if err := out.Encode([]any{"queue", size, count, err.Error(), closed.Error()}); err != nil {
			panic(err)
		}
	}
	s, peer := open()
	defer peer.Close()
	finished := make(chan error, 1)
	delivered := make(chan string, 1)
	resume := make(chan struct{})
	handler := func(src netip.AddrPort, packet []byte) error {
		delivered <- fmt.Sprintf("%v %s", src, packet)
		<-resume
		return errors.New("consumer stopped")
	}
	go func() { finished <- s.Run(handler) }()
	if err := s.Send(remote, []byte("outbound")); err != nil {
		panic(err)
	}
	outbound, err := f.ReadRecord(peer)
	if err != nil {
		panic(err)
	}
	incoming, err := f.EncodePacket(remote, []byte("payload"))
	if err != nil {
		panic(err)
	}
	for _, data := range [][]byte{f.HelloRecord(), {0x17, 3, 3, 0, 2, 0, 0xaa}, incoming} {
		if err := f.WriteRecord(peer, data); err != nil {
			panic(err)
		}
	}
	message := <-delivered
	duplicate := s.Run(handler)
	close(resume)
	first := <-finished
	again := s.Close()
	after := s.Run(handler)
	if _, err = peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		panic(err)
	}
	if err := out.Encode([]any{"run", outbound.Remote.String(), string(outbound.Packet), message, duplicate.Error(), first.Error(), again.Error(), after.Error()}); err != nil {
		panic(err)
	}
}
