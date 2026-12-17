// Private test planet. Run only with the loopback-only namespace set up by
// zerotier-parity.py. All identities and endpoint addresses are disposable.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	zt "github.com/metacubex/zerotier-go"
	ztip "github.com/metacubex/zerotier-go/iplink"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func startRelay(local netip.Addr, relayPorts *sync.Map, relayRx, relayTx *atomic.Uint64) (net.Listener, error) {
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return nil, err
	}
	go func() {
		hello := []byte{0x17, 0x03, 0x03, 0, 4, 1, 16, 0, 2}
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var header [5]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				length := int(binary.BigEndian.Uint16(header[3:5]))
				if length != 4 {
					return
				}
				var version [4]byte
				if _, err := io.ReadFull(conn, version[:]); err != nil {
					return
				}
				if _, err := conn.Write(hello); err != nil {
					return
				}
				udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
				if err != nil {
					return
				}
				port := udp.LocalAddr().(*net.UDPAddr).AddrPort().Port()
				relayPorts.Store(port, struct{}{})
				defer func() {
					udp.Close()
					relayPorts.Delete(port)
				}()
				var writeMu sync.Mutex
				go func() {
					buf := make([]byte, 65535)
					for {
						n, src, err := udp.ReadFromUDPAddrPort(buf)
						if err != nil {
							conn.Close()
							return
						}
						addr := src.Addr().Unmap()
						if !addr.Is4() {
							continue
						}
						record := make([]byte, 12+n)
						record[0], record[1], record[2] = 0x17, 0x03, 0x03
						binary.BigEndian.PutUint16(record[3:5], uint16(n+7))
						record[5] = 4
						ip4 := addr.As4()
						copy(record[6:10], ip4[:])
						binary.BigEndian.PutUint16(record[10:12], src.Port())
						copy(record[12:], buf[:n])
						relayTx.Add(1)
						writeMu.Lock()
						_, err = conn.Write(record)
						writeMu.Unlock()
						if err != nil {
							return
						}
					}
				}()
				for {
					if _, err := io.ReadFull(conn, header[:]); err != nil {
						return
					}
					length = int(binary.BigEndian.Uint16(header[3:5]))
					payload := make([]byte, length)
					if _, err := io.ReadFull(conn, payload); err != nil {
						return
					}
					if length == 4 {
						continue
					}
					if length < 7 || payload[0] != 4 {
						return
					}
					ip := netip.AddrFrom4([4]byte(payload[1:5]))
					dstPort := binary.BigEndian.Uint16(payload[5:7])
					if ip != local || dstPort == 0 {
						continue
					}
					relayRx.Add(1)
					if _, err := udp.WriteToUDPAddrPort(payload[7:], netip.AddrPortFrom(ip, dstPort)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return listener, nil
}

func main() {
	directory := flag.String("directory", "", "private fixture directory")
	dual := flag.Bool("dual", true, "serve an IPv4 and IPv6 ad hoc network")
	bind := flag.String("bind", "192.0.2.1", "isolated loopback IPv4 address")
	relayOnly := flag.Bool("relay-only", false, "accept wire packets only from the local TCP fallback relay")
	flag.Parse()
	if *directory == "" {
		panic("missing directory")
	}
	root, err := zt.GenerateIdentity()
	check(err)
	client, err := zt.GenerateIdentity()
	check(err)
	public, err := zt.ParseIdentity(client.PublicString())
	check(err)

	local := netip.MustParseAddr(*bind)
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	check(err)
	defer udp.Close()
	var relayPorts sync.Map
	var relayRx, relayTx atomic.Uint64
	relay, err := startRelay(local, &relayPorts, &relayRx, &relayTx)
	check(err)
	defer relay.Close()
	planet := zt.World{
		Type: zt.WorldTypePlanet, ID: 42, Timestamp: 1,
		UpdatesMustBeSignedBy: root.PublicKey(),
		Roots:                 []zt.WorldRoot{{Identity: root, Endpoints: []netip.AddrPort{udp.LocalAddr().(*net.UDPAddr).AddrPort()}}},
	}
	data, err := planet.Serialize()
	check(err)
	check(os.WriteFile(filepath.Join(*directory, "planet"), data, 0600))
	check(os.WriteFile(filepath.Join(*directory, "client"), []byte(client.SecretString()), 0600))
	id := uint64(0xff0050ffff000000)
	if *dual {
		id = 0xff0a000000000001 | root.Address().Uint64()<<8
	}
	frames := make(chan zt.Frame, 2048)
	var received, sent, delivered, dropped atomic.Uint64
	node, err := zt.NewNode(zt.NodeConfig{
		Identity: root, Planet: &planet,
		OnFrame: func(frame zt.Frame) { frames <- frame },
		Sender: zt.WireSenderFunc(func(_ int64, remote netip.AddrPort, packet []byte) error {
			if remote.Addr().Unmap() != local {
				return errors.New("non-fixture endpoint")
			}
			sent.Add(1)
			_, err := udp.WriteToUDPAddrPort(packet, remote)
			return err
		}),
	})
	check(err)
	defer node.Close()
	check(node.MahoroSeed(public))
	check(node.Join(id))
	network, ok := node.Network(id)
	if !ok || network.Status != zt.NetworkStatusOK {
		panic("ad hoc network unavailable")
	}
	link, err := ztip.New(id, node)
	check(err)
	check(link.ApplyNetworkConfig(network.Config))
	stack, err := openStack(network.Config.Assigned, int(network.Config.MTU))
	check(err)
	defer stack.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go node.RunBackgroundTasks(ctx)
	go link.RunBackgroundTasks(ctx)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case frame := <-frames:
				packet, err := link.HandleFrame(frame)
				if err != nil {
					dropped.Add(1)
				} else if len(packet) != 0 {
					delivered.Add(1)
					check(stack.input(packet))
				}
			case packet, ok := <-stack.output:
				if !ok {
					return
				}
				if link.WritePacket(packet) != nil {
					dropped.Add(1)
				}
			}
		}
	}()
	metadata := map[string]any{
		"network": fmt.Sprintf("%016x", id),
		"root":    root.Address().String(),
		"public":  client.PublicString(),
		"relay":   relay.Addr().String(),
	}
	for _, addr := range network.Config.Assigned {
		if addr.Addr().Is4() {
			metadata["ipv4"] = addr.Addr().String()
		} else {
			metadata["ipv6"] = addr.Addr().String()
		}
	}
	check(json.NewEncoder(os.Stdout).Encode(metadata))
	go func() {
		for range time.Tick(2 * time.Second) {
			fmt.Fprintf(os.Stderr, "rx=%d tx=%d ip=%d dropped=%d relay_rx=%d relay_tx=%d\n",
				received.Load(), sent.Load(), delivered.Load(), dropped.Load(), relayRx.Load(), relayTx.Load())
		}
	}()
	buffer := make([]byte, 65535)
	for {
		n, remote, err := udp.ReadFromUDPAddrPort(buffer)
		check(err)
		if remote.Addr().Unmap() != local {
			panic("non-fixture sender")
		}
		if *relayOnly {
			if _, ok := relayPorts.Load(remote.Port()); !ok {
				dropped.Add(1)
				continue
			}
		}
		received.Add(1)
		if err := node.ProcessWirePacket(7, remote, buffer[:n], time.Now()); err != nil {
			dropped.Add(1)
		}
	}
}
