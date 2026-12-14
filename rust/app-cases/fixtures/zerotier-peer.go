// Private test planet. Run only with the loopback-only namespace set up by
// zerotier-parity.py. All identities and endpoint addresses are disposable.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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

func main() {
	directory := flag.String("directory", "", "private fixture directory")
	dual := flag.Bool("dual", true, "serve an IPv4 and IPv6 ad hoc network")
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

	local := netip.MustParseAddr("192.0.2.1")
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	check(err)
	defer udp.Close()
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
	metadata := map[string]any{"network": fmt.Sprintf("%016x", id), "root": root.Address().String(), "public": client.PublicString()}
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
			fmt.Fprintf(os.Stderr, "rx=%d tx=%d ip=%d dropped=%d\n", received.Load(), sent.Load(), delivered.Load(), dropped.Load())
		}
	}()
	buffer := make([]byte, 65535)
	for {
		n, remote, err := udp.ReadFromUDPAddrPort(buffer)
		check(err)
		if remote.Addr().Unmap() != local {
			panic("non-fixture sender")
		}
		received.Add(1)
		if err := node.ProcessWirePacket(7, remote, buffer[:n], time.Now()); err != nil {
			dropped.Add(1)
		}
	}
}
