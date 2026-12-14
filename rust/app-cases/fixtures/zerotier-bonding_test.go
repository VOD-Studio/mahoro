// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Compiled only into a disposable copy of the pinned module by the fixture.
package zerotier

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"os"
	"testing"
	"time"
)

type bondInput struct {
	Kind, Text, Payload string
	Code, Verb          uint8
	EtherType           uint16
	Options             BondingOptions
	Method, Mode        *uint8
	Policy              BondingPolicy
	Override            *BondingPolicy
	Root                bool
	Paths               []struct {
		Socket          int64
		Endpoint        string
		Latency, Jitter time.Duration
		Loss, Error     float64
	}
	At          time.Duration
	ID          uint64
	Flow        int32
	Path        int
	Touch, Wire []int
}

func (in bondInput) run(t *testing.T, probe *bondProbe) any {
	switch in.Kind {
	case "text":
		p, pErr := ParseBondingPolicy(in.Text)
		m, mErr := ParseBondingLinkSelectMethod(in.Text)
		var l BondingLinkMode
		lErr := l.UnmarshalText([]byte(in.Text))
		return []any{p, errorText(pErr), m, errorText(mErr), l, errorText(lErr),
			BondingPolicy(in.Code), BondingLinkSelectMethod(in.Code), BondingLinkMode(in.Code)}
	case "options":
		options := in.Options
		if in.Method != nil {
			options.LinkSelectMethod = BondingLinkSelectMethod(*in.Method)
		}
		if in.Mode != nil {
			options.Links[0].Mode = BondingLinkMode(*in.Mode)
		}
		normalized, err := normalizeBondingOptions(options)
		if errorText(err) != errorText(ValidateBondingOptions(options)) {
			t.Fatal("normalization and validation differ")
		}
		if err != nil {
			return err.Error()
		}
		return normalized
	case "flow":
		payload, err := hex.DecodeString(in.Payload)
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewPacket(NewAddress(1), NewAddress(2), Verb(in.Verb))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Append(payload...); err != nil {
			t.Fatal(err)
		}
		return []any{frameFlowID(Frame{EtherType: in.EtherType, Payload: payload}), packetFlowID(p), packetNetworkID(p)}
	default:
		return probe.step(t, in)
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestMahoroBondingOracle(t *testing.T) {
	var probe bondProbe
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var input bondInput
		if err := dec.Decode(&input); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		if err := enc.Encode(input.run(t, &probe)); err != nil {
			t.Fatal(err)
		}
	}
}

// Drive the actual unexported state machine at a fixed synthetic clock.
type bondProbe struct {
	node *Node
	peer *peer
	keys []pathKey
}

func (p *bondProbe) step(t *testing.T, in bondInput) any {
	now := time.Unix(1000, 0).Add(in.At)
	if in.Kind == "start" {
		options, err := normalizeBondingOptions(in.Options)
		if err != nil {
			t.Fatal(err)
		}
		p.node = &Node{bondingPolicy: in.Policy, bondingOptions: options}
		p.peer = &peer{root: in.Root, paths: make(map[pathKey]*peerPathState), bondFlows: make(map[int32]bondFlow)}
		p.keys = nil
		if in.Override != nil {
			p.node.peerPaths = map[Address]PeerPathConfig{p.peer.identity.Address(): {BondingPolicySet: true, BondingPolicy: *in.Override}}
		}
		for _, path := range in.Paths {
			key := pathKey{localSocket: path.Socket, endpoint: netip.MustParseAddrPort(path.Endpoint)}
			p.keys = append(p.keys, key)
			p.peer.paths[key] = &peerPathState{lastReceive: now, bondLatency: path.Latency, jitter: path.Jitter, loss: path.Loss, packetError: path.Error}
		}
	}
	n, peer := p.node, p.peer
	for _, i := range in.Touch {
		peer.paths[p.keys[i]].lastReceive = now
	}
	for _, i := range in.Wire {
		peer.paths[p.keys[i]].activity = newWirePathActivity(now)
	}
	var selected []pathKey
	switch in.Kind {
	case "start":
	case "maintain":
		n.maintainBondLocked(peer, n.bondingPolicyForPeerLocked(peer), n.bondingOptionsForPeerLocked(peer), now)
	case "select":
		selected = n.bondedPathsLocked(peer, Verb(in.Verb), in.Flow, in.ID, now, nil)
	default:
		t.Fatalf("unknown probe %q", in.Kind)
	}
	var paths []any
	for _, key := range p.keys {
		state := peer.paths[key]
		paths = append(paths, []any{
			state.bondAlive, state.bondEligible, state.bondAvoid, state.bondNegotiated,
			state.bondRefractory, state.bondScore, state.bondAssignedFlows,
			math.Float64bits(state.bondQuality), math.Float64bits(state.bondCapacity),
		})
	}
	return []any{p.indices(selected), p.indices(peer.bondPaths), p.index(peer.bondActive),
		p.indices(peer.bondFailover), len(peer.bondFlows), paths}
}

func (p *bondProbe) index(key pathKey) int {
	for i, candidate := range p.keys {
		if candidate == key {
			return i
		}
	}
	return -1
}

func (p *bondProbe) indices(keys []pathKey) []int {
	list := make([]int, 0, len(keys))
	for _, key := range keys {
		list = append(list, p.index(key))
	}
	return list
}
