// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Local table-driven checks of pending replies and diagnostic state transitions.
package zerotier

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestMahoroTraceBroadcast(t *testing.T) {
	local, remote, n, _ := newTestNodeWithPeer(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.bondingPolicy = BondingBroadcast
	peer := n.peers[remote.Address()]
	const networkID = uint64(0x1234567890abcdef)
	var cases [][]int
	for _, version := range []byte{11, 13} {
		peer.protocol = version
		for count := 2; count <= 5; count++ {
			paths := make([]pathKey, count)
			for i := range paths {
				paths[i] = pathKey{localSocket: int64(i + 1), endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 9993)}
			}
			for failures := 0; failures < 1<<count; failures++ {
				now := time.Now()
				for key := range peer.paths {
					n.deletePeerPathLocked(peer, key)
				}
				for _, path := range paths {
					n.addPeerPathLocked(peer, path, &peerPathState{lastReceive: now, priority: 1}, now)
				}
				var id uint64
				attempts := 0
				n.sender = WireSenderFunc(func(socket int64, _ netip.AddrPort, data []byte) error {
					current := binary.BigEndian.Uint64(data)
					if attempts != 0 && current != id {
						t.Fatal("mismatched broadcast identifiers")
					}
					attempts++
					id = current
					if failures&(1<<(socket-1)) != 0 {
						return errors.New("synthetic send error")
					}
					return nil
				})
				packet, err := NewPacket(remote.Address(), local.Address(), VerbExtFrame)
				if err != nil {
					t.Fatal(err)
				}
				n.pending[packet.PacketID()] = pendingRequest{verb: VerbExtFrame, peer: remote.Address(), networkID: networkID, sentAt: now}
				_ = n.sendPacketLocked(peer, packet, true)
				remaining := func() int {
					if tracked, ok := n.pending[id]; ok {
						if tracked.replyPaths == nil {
							t.Fatal("missing per-path expectations")
						}
						return len(tracked.replyPaths.remaining)
					}
					return 0
				}
				row := []int{attempts, remaining()}
				response, _ := NewPacket(local.Address(), remote.Address(), VerbError)
				_ = response.Append(byte(VerbExtFrame))
				_ = response.AppendUint64(id)
				_ = response.Append(1)
				if err = n.handleErrorLocked(peer, response, now); err != nil {
					t.Fatal(err)
				}
				row = append(row, remaining())
				ok, _ := NewPacket(local.Address(), remote.Address(), VerbOK)
				_ = ok.Append(byte(VerbExtFrame))
				_ = ok.AppendUint64(id)
				_ = ok.AppendUint64(networkID)
				for _, path := range paths {
					for i := 0; i < 2; i++ {
						if err = n.handleOKLocked(path.localSocket, path.endpoint, peer, ok, now); err != nil {
							t.Fatal(err)
						}
						row = append(row, remaining())
					}
				}
				cases = append(cases, row)
			}
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(cases); err != nil {
		t.Fatal(err)
	}
}
