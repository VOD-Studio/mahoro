// Prints the UDP target host and port the pinned Hysteria 1 client writes for tunnel addresses.
//
// It follows the reference path: the tunnel passes Metadata.UDPAddr() to the outbound packet
// connection, which formats it with sing's Socksaddr and splits it again with utils.SplitHostPort.
//
//	go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/hysteria-udp-host-probe.go
package main

import (
	"fmt"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/hysteria/utils"
	M "github.com/metacubex/sing/common/metadata"
)

func main() {
	addresses := []string{
		"192.0.2.1", "0.0.0.0", "255.255.255.255",
		"::ffff:192.0.2.1", "::ffff:0:0",
		"::", "::1", "2001:db8::1", "2001:db8:0:0:1:0:0:1", "2001:db8::ffff:0:1",
		"::192.0.2.1", "64:ff9b::192.0.2.1", "fe80::1%2", "::ffff:198.51.100.7%3",
	}
	for _, address := range addresses {
		for _, port := range []uint16{0, 65535} {
			metadata := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr(address), DstPort: port}
			host, wirePort, err := utils.SplitHostPort(M.SocksaddrFromNet(metadata.UDPAddr()).String())
			if err != nil {
				panic(err)
			}
			fmt.Printf("%s|%d|%s|%d\n", address, port, host, wirePort)
		}
	}
}
