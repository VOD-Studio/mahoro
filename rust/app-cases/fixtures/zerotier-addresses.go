// Record MAC and managed IPv6 conversions from the pinned, in-memory Go implementation.
// Run with go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-addresses.go
package main

import (
	"encoding/hex"
	"encoding/json"
	"os"

	zt "github.com/metacubex/zerotier-go"
)

func main() {
	encoder := json.NewEncoder(os.Stdout)
	for _, network := range []uint64{0, 1, 0x1122334455667750, 0x89abcdef12345678, 0xffffffffffffff52, 0xffffffffffffffff} {
		for _, input := range []uint64{0, 1, 0x123456789a, 0xfeffffffff, 0xff00000001, 0x123456789abcdef0} {
			node := zt.NewAddress(input)
			mac := zt.MACForAddress(node, network)
			raw := mac.Bytes()
			rfc := zt.RFC4193Address(network, node)
			plane := zt.SixPlaneAddress(network, node)
			rfcNode, rfcOK := zt.AddressFromRFC4193(network, rfc.Addr())
			planeNode, planeOK := zt.AddressFromSixPlane(network, plane.Addr())
			if err := encoder.Encode([]any{
				network, input, mac.String(), hex.EncodeToString(raw[:]), mac.Uint64(), mac.Address(network).Uint64(),
				rfc.String(), rfcNode.Uint64(), rfcOK, plane.String(), planeNode.Uint64(), planeOK,
			}); err != nil {
				panic(err)
			}
		}
	}
}
