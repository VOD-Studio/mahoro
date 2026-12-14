// Test-only accessors compiled into the pinned Go library through -overlay.
package zerotier

import "net/netip"

func MahoroSplitPacket(packet []byte, mtu int) ([][]byte, error) {
	var pieces [][]byte
	n := Node{sender: WireSenderFunc(func(_ int64, _ netip.AddrPort, data []byte) error {
		pieces = append(pieces, data)
		return nil
	})}
	_, err := n.sendWirePacketViaPathLocked(pathKey{}, packet, mtu)
	return pieces, err
}
