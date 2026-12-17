// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Record socket selection and lifecycle against the pinned public transport API.
// All I/O is synthetic and confined to this process.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	zt "github.com/metacubex/zerotier-go"
	t "github.com/metacubex/zerotier-go/transport"
)

type dialer struct {
	writes                    []string
	connected                 int
	next                      uint16
	failV6, failAll, specific bool
	mu                        sync.Mutex
}

type packet struct {
	owner  *dialer
	addr   netip.AddrPort
	buf    [2]int
	closed chan struct{}
	once   sync.Once
	name   string
}

func (p *packet) Close() error                             { p.once.Do(func() { close(p.closed) }); return nil }
func (p *packet) LocalAddr() net.Addr                      { return net.UDPAddrFromAddrPort(p.addr) }
func (p *packet) RemoteAddr() net.Addr                     { return nil }
func (p *packet) SetReadBuffer(v int) error                { p.buf[0] = v; return errors.New("read buffer") }
func (p *packet) SetWriteBuffer(v int) error               { p.buf[1] = v; return nil }
func (p *packet) SetDeadline(time.Time) error              { return nil }
func (p *packet) SetReadDeadline(time.Time) error          { return nil }
func (p *packet) SetWriteDeadline(time.Time) error         { return nil }
func (p *packet) Read(_ []byte) (int, error)               { <-p.closed; return 0, net.ErrClosed }
func (p *packet) ReadFrom(_ []byte) (int, net.Addr, error) { <-p.closed; return 0, nil, net.ErrClosed }
func (p *packet) Write(data []byte) (int, error)           { return p.WriteTo(data, nil) }
func (p *packet) WriteTo(data []byte, _ net.Addr) (int, error) {
	if p.buf != [2]int{1 << 20, 1 << 20} {
		panic("missing buffer size")
	}
	p.owner.writes = append(p.owner.writes, p.name)
	if data[0] == 1 || data[0] == 2 && p.addr.Port() == 22001 {
		return 0, errors.New("send failure")
	}
	if data[0] == 3 {
		return len(data) - 1, nil
	}
	return len(data), nil
}

func (d *dialer) ListenPacket(_ context.Context, network, raw string, _ netip.AddrPort) (net.PacketConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failAll || network == "udp6" && d.failV6 {
		return nil, errors.New("bind " + network)
	}
	addr := netip.MustParseAddrPort(raw)
	port := addr.Port()
	if port == 0 {
		d.next++
		port = d.next
	}
	ip := addr.Addr()
	if d.specific && network == "udp4" {
		ip = netip.MustParseAddr("10.33.0.3")
	}
	local := netip.AddrPortFrom(ip, port)
	return &packet{owner: d, addr: local, closed: make(chan struct{}), name: local.String()}, nil
}

func (d *dialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	if network != "udp" {
		panic(network)
	}
	d.connected++
	return &packet{owner: d, name: fmt.Sprintf("connected %s #%d", address, d.connected), addr: netip.MustParseAddrPort("127.0.0.1:2022"), closed: make(chan struct{})}, nil
}

func interfaces() ([]t.Interface, error) {
	var result []t.Interface
	for i, name := range []string{"lan0", "wan0", "loop", "down"} {
		flags := net.FlagUp
		if name == "loop" {
			flags |= net.FlagLoopback
		}
		if name == "down" {
			flags = 0
		}
		result = append(result, t.Interface{Name: name, Flags: flags, Addresses: []netip.Prefix{
			netip.MustParsePrefix(fmt.Sprintf("10.4.%d.1/24", i)),
			netip.MustParsePrefix(fmt.Sprintf("fd00:%d::1/64", i+1)),
		}})
	}
	return result, nil
}

func reason(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
func sorted(addresses []netip.AddrPort) []string {
	out := []string{}
	for _, addr := range addresses {
		out = append(out, addr.String())
	}
	sort.Strings(out)
	return out
}

func main() {
	enc := json.NewEncoder(os.Stdout)
	emit := func(value any) {
		if err := enc.Encode(value); err != nil {
			panic(err)
		}
	}
	for _, scenario := range []string{"shared", "primary", "specific", "v4", "unavailable", "required", "connected", "forced"} {
		d := &dialer{next: 22000, failAll: scenario == "required" || scenario == "unavailable", failV6: scenario == "v4", specific: scenario == "specific"}
		c := t.Config{Dialer: d, SharedUDP: scenario != "connected", RequireSharedUDP: scenario == "required" || scenario == "v4", Interfaces: interfaces, TCPFallbackMode: t.TCPFallbackDisabled}
		switch scenario {
		case "primary":
			c.PrimaryPort = 9993
			c.SecondaryPort = -1
		case "specific":
			c.InterfaceName = "wan0"
		case "forced":
			c.TCPFallbackMode = t.TCPFallbackForce
		}
		tr, err := t.New(c)
		if err != nil {
			panic(err)
		}
		node := &zt.Node{}
		start := func() string { return reason(tr.Start(context.Background(), node)) }
		send := func(handle int64, remote netip.AddrPort, mode byte) string {
			return reason(tr.Send(handle, remote, []byte{mode, 1, 2, 3}))
		}
		v4 := netip.MustParseAddrPort("10.2.3.4:9993")
		v6 := netip.MustParseAddrPort("[fd00::abcd]:9993")
		before := send(-1, v4, 0)
		first, second := start(), start()
		emit([]any{"start", scenario, before, first, second, sorted(tr.LocalAddresses()), sorted(tr.DirectPaths())})
		for _, remote := range []netip.AddrPort{v4, v6} {
			for _, handle := range []int64{-1, 0, 1, 2, 3, 4, 1 << 46} {
				for _, mode := range []byte{0, 1, 2, 3, 0} {
					d.writes = []string{}
					result := send(handle, remote, mode)
					sort.Strings(d.writes)
					emit([]any{"send", handle, remote.String(), mode, d.writes, result})
				}
			}
		}
		if err := tr.Close(); err != nil {
			panic(err)
		}
		tr.Wait()
		emit([]any{"close", start(), send(0, v4, 0), reason(tr.Close()), sorted(tr.LocalAddresses()), sorted(tr.DirectPaths())})
	}
}
