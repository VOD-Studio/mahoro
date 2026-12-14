// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Local application endpoints for the synthetic ZeroTier peer. All listeners
// live on the peer's in-memory IP stack. No host network sockets are opened.
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/metacubex/mipstack"
	"github.com/miekg/dns"
)

type echoStack struct {
	stack   *mipstack.Stack
	output  <-chan []byte
	done    chan struct{}
	once    sync.Once
	workers sync.WaitGroup
}

func openStack(addrs []netip.Prefix, mtu int) (*echoStack, error) {
	if mtu < 68 || mtu > 65535 {
		return nil, errors.New("invalid echo peer MTU")
	}
	addrs = append([]netip.Prefix(nil), addrs...)
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: addrs, MTU: uint32(mtu)})
	if err != nil {
		return nil, err
	}
	if err = stack.Start(); err != nil {
		stack.Close()
		return nil, err
	}
	ctx := context.Background()
	echo := netip.AddrPortFrom(netip.Addr{}, 51234)
	tcp, err := stack.ListenTCP(ctx, "tcp", echo)
	if err != nil {
		stack.Close()
		return nil, err
	}
	udp, err := stack.ListenUDP(ctx, "udp", echo)
	if err != nil {
		stack.Close()
		return nil, err
	}
	resolver, err := stack.ListenUDP(ctx, "udp", netip.AddrPortFrom(netip.Addr{}, 53))
	if err != nil {
		stack.Close()
		return nil, err
	}
	packets := make(chan []byte, 128)
	peer := &echoStack{stack: stack, output: packets, done: make(chan struct{})}
	peer.workers.Add(4)
	go peer.readPackets(mtu, packets)
	go peer.acceptTCP(tcp)
	go peer.replyUDP(udp, func(data []byte) []byte { return data })
	go peer.replyUDP(resolver, func(data []byte) []byte { return peerDNS(addrs, data) })
	return peer, nil
}

func (peer *echoStack) input(packet []byte) error {
	_, err := peer.stack.Write([][]byte{packet}, 0)
	return err
}

func (peer *echoStack) close() {
	peer.once.Do(func() {
		close(peer.done)
		peer.stack.Close()
		peer.workers.Wait()
	})
}

func (peer *echoStack) readPackets(mtu int, packets chan<- []byte) {
	defer peer.workers.Done()
	defer close(packets)
	buffer := make([]byte, mtu)
	sizes := []int{0}
	for {
		n, err := peer.stack.Read([][]byte{buffer}, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		select {
		case packets <- append([]byte(nil), buffer[:sizes[0]]...):
		case <-peer.done:
			return
		}
	}
}

func (peer *echoStack) acceptTCP(listener net.Listener) {
	defer peer.workers.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		peer.workers.Add(1)
		go func(conn net.Conn) {
			defer peer.workers.Done()
			defer conn.Close()
			io.Copy(conn, conn)
		}(conn)
	}
}

func (peer *echoStack) replyUDP(conn net.PacketConn, reply func([]byte) []byte) {
	defer peer.workers.Done()
	packet := make([]byte, 65535)
	for {
		n, src, err := conn.ReadFrom(packet)
		if err != nil {
			return
		}
		if response := reply(packet[:n]); response != nil {
			conn.WriteTo(response, src)
		}
	}
}

func peerDNS(addrs []netip.Prefix, data []byte) []byte {
	var query, reply dns.Msg
	if query.Unpack(data) != nil || query.Response || len(query.Question) != 1 {
		return nil
	}
	reply.SetReply(&query)
	reply.Authoritative = true
	question := query.Question[0]
	if !strings.EqualFold(question.Name, "peer.test.") {
		reply.Rcode = dns.RcodeNameError
	} else if question.Qclass == dns.ClassINET {
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: question.Qclass, Ttl: 30}
		for _, local := range addrs {
			ip := local.Addr().Unmap()
			switch {
			case question.Qtype == dns.TypeA && ip.Is4():
				reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: ip.AsSlice()})
			case question.Qtype == dns.TypeAAAA && ip.Is6():
				reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: header, AAAA: ip.AsSlice()})
			}
		}
	}
	result, err := reply.Pack()
	if err != nil {
		return nil
	}
	return result
}
