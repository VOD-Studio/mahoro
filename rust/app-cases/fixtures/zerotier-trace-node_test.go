// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// The fixture uses a private one-peer planet. Its sender opens each outgoing
// packet in memory. No network sockets or persistent identities are used.
package zerotier

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"sort"
	"testing"
	"time"
)

func TestMahoroTraceNode(t *testing.T) {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var start struct {
		Local, Peer           string
		Endpoints             []netip.AddrPort
		Level                 uint64
		Receive, LowBandwidth bool
		Direct                []netip.AddrPort
	}
	if err := dec.Decode(&start); err != nil {
		t.Fatal(err)
	}
	local, err := ParseIdentity(start.Local)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ParseIdentity(start.Peer)
	if err != nil {
		t.Fatal(err)
	}
	key, err := local.Agree(peer)
	if err != nil {
		t.Fatal(err)
	}
	root := WorldRoot{Identity: peer, Endpoints: start.Endpoints}
	planet := World{Type: WorldTypePlanet, ID: 1, Timestamp: 1, UpdatesMustBeSignedBy: peer.PublicKey(), Roots: []WorldRoot{root}}
	var sends, records, changes []any
	config := NodeConfig{Identity: local, Planet: &planet,
		RemoteTraceTarget: peer.Address(), RemoteTraceLevel: start.Level,
		LowBandwidth: start.LowBandwidth,
		DirectPaths:  func() []netip.AddrPort { return start.Direct },
		OnEvent: func(event Event) {
			if event.Type == EventLocalSurfaceChanged {
				changes = append(changes, []any{event.ReporterAddress.Uint64(), event.PeerRole == PeerRoleMoon, event.Endpoint.String(), event.PreviousEndpoint.String(), event.PathCount})
			}
		},
		Sender: WireSenderFunc(func(socket int64, endpoint netip.AddrPort, wire []byte) error {
			if len(wire) == 4 {
				sends = append(sends, []any{socket, endpoint.String(), "rendezvous", ""})
				return nil
			}
			p, e := ParsePacket(wire)
			if e != nil {
				t.Fatal(e)
			}
			if e = p.Dearmor(key[:]); e != nil {
				t.Fatal(e)
			}
			if e = p.Uncompress(); e != nil {
				t.Fatal(e)
			}
			// Correlation IDs, timestamps and ephemeral bytes differ across runs.
			data := ""
			if p.Verb() == VerbRemoteTrace || p.Verb() == VerbPushDirectPaths {
				data = hex.EncodeToString(p.Payload())
			}
			sends = append(sends, []any{socket, endpoint.String(), uint8(p.Verb()), data})
			return nil
		}),
	}
	if start.Receive {
		config.OnRemoteTrace = func(value RemoteTrace) {
			records = append(records, []any{value.Origin.Uint64(), hex.EncodeToString([]byte(value.Data))})
		}
	}
	n, err := NewNode(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = enc.Encode("ready"); err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	for {
		var in struct {
			Wire, Endpoint string
			Socket         int64
			Millis         int64
			Hello          uint64
		}
		if err = dec.Decode(&in); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		sends, records, changes = []any{}, []any{}, []any{}
		wire, e := hex.DecodeString(in.Wire)
		if e != nil {
			t.Fatal(e)
		}
		now := base.Add(time.Duration(in.Millis) * time.Millisecond)
		if in.Hello != 0 {
			// Correlate both implementations to the same random HELLO identifier.
			n.pending[in.Hello] = pendingRequest{peer: peer.Address(), verb: VerbHello, sentAt: base, priority: 1}
		}
		reason := ""
		if e = n.ProcessWirePacket(in.Socket, netip.MustParseAddrPort(in.Endpoint), wire, now); e != nil {
			reason = e.Error()
		}
		surfaces := []string{}
		for _, address := range n.SurfaceAddresses() {
			surfaces = append(surfaces, address.String())
		}
		sort.Strings(surfaces)
		if err = enc.Encode([]any{reason, sends, records, changes, surfaces}); err != nil {
			t.Fatal(err)
		}
	}
}
