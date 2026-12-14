// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Compiled only into a disposable copy of the pinned module by the fixture.
package zerotier

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	At            time.Duration
	ID            uint64
	Flow          int32
	Path          int
	Touch, Wire   []int
	Fail          bool
	Local, Remote uint64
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
	n.physicalMTU = DefaultPhysicalMTU
	type emission struct {
		Verb    uint8
		Payload string
	}
	sent := map[int]emission{}
	var id *uint64
	n.sender = WireSenderFunc(func(socket int64, remote netip.AddrPort, data []byte) error {
		packet, err := ParsePacket(data)
		if err != nil {
			t.Fatal(err)
		}
		if err = packet.Dearmor(peer.key[:]); err != nil {
			t.Fatal(err)
		}
		index := p.index(pathKey{localSocket: socket, endpoint: remote})
		if _, dup := sent[index]; dup {
			t.Fatal("duplicate control packet")
		}
		sent[index] = emission{uint8(packet.Verb()), hex.EncodeToString(packet.Payload())}
		packetID := packet.PacketID()
		id = &packetID
		if in.Fail {
			return errors.New("fixture send failure")
		}
		return nil
	})
	for _, i := range in.Touch {
		peer.paths[p.keys[i]].lastReceive = now
	}
	for _, i := range in.Wire {
		peer.paths[p.keys[i]].activity = newWirePathActivity(now)
	}
	var selected []pathKey
	switch in.Kind {
	case "start":
	case "negotiate":
		n.processBondNegotiationLocked(peer, n.bondingOptionsForPeerLocked(peer), now)
	case "incoming", "qos", "reply":
		payload, err := hex.DecodeString(in.Payload)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := NewPacket(NewAddress(1), NewAddress(2), Verb(in.Verb))
		if err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint64(packet.data, in.ID)
		if err = packet.Append(payload...); err != nil {
			t.Fatal(err)
		}
		if in.Kind == "incoming" {
			n.recordIncomingBondPacketLocked(peer, p.keys[in.Path], packet, in.Flow, now)
		} else if in.Kind == "reply" {
			n.identity.address = NewAddress(in.Local)
			peer.identity.address = NewAddress(in.Remote)
			if err = n.handlePathNegotiationLocked(peer, p.keys[in.Path], packet, now); err != nil {
				t.Fatal(err)
			}
		} else if err = n.handleQoSMeasurementLocked(peer, p.keys[in.Path], packet, now); err != nil {
			t.Fatal(err)
		}
	case "outgoing":
		n.recordOutgoingBondPacketLocked(peer, p.keys[in.Path], in.ID, 0, Verb(in.Verb), in.Flow, now)
	case "send":
		n.sendQoSMeasurementsLocked(peer, now)
	case "maintain":
		n.maintainBondLocked(peer, n.bondingPolicyForPeerLocked(peer), n.bondingOptionsForPeerLocked(peer), now)
	case "select":
		selected = n.bondedPathsLocked(peer, Verb(in.Verb), in.Flow, in.ID, now, nil)
	default:
		t.Fatalf("unknown probe %q", in.Kind)
	}
	paths := make([]any, 0, len(p.keys))
	for _, key := range p.keys {
		state := peer.paths[key]
		paths = append(paths, []any{
			state.bondAlive, state.bondEligible, state.bondAvoid, state.bondNegotiated,
			state.bondRefractory, state.bondScore, state.bondAssignedFlows,
			math.Float64bits(state.bondQuality), math.Float64bits(state.bondCapacity),
			state.bondPacketsIn, state.bondPacketsOut, len(state.qosIncoming), len(state.qosOutgoing),
			state.bondLatency, state.jitter, math.Float64bits(state.loss), math.Float64bits(state.packetError),
			sinceStart(state.lastQoSSent), sinceStart(state.lastQoSReceive),
		})
	}
	state := []any{p.indices(selected), p.indices(peer.bondPaths), p.index(peer.bondActive),
		p.indices(peer.bondFailover), len(peer.bondFlows), paths, sent,
		p.index(peer.bondNegotiated), peer.bondLocalUtility, peer.bondNegotiationTries}
	if in.Kind == "negotiate" {
		return map[string]any{"ID": id, "State": state}
	}
	return state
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

func sinceStart(stamp time.Time) any {
	if stamp.IsZero() {
		return nil
	}
	return stamp.Sub(time.Unix(1000, 0))
}
