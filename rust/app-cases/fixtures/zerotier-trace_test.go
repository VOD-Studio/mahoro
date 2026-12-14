// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Test-only access to the pinned encoder, with an empty memory store, no
// transport and no roots. All trace records stay in the unresolved-peer queue.
package zerotier

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"strconv"
	"testing"
)

type traceInput struct {
	Kind, Reason, Frame, Log, CapLog, Wire              string
	Target, Level, Network, NetworkTarget, NetworkLevel uint64
	Source, Destination, PacketID                       uint64
	Remote, Local                                       string
	Socket                                              int64
	Scope                                               int
	Hops, Verb                                          uint8
	Inbound, NoTee, Accept, Super, Redirect             bool
	Capability                                          *uint32
	MoreTargets                                         []uint64
	CredentialType                                      uint8
	Info                                                *uint64
	Count                                               int
}

func (in traceInput) run(t *testing.T) any {
	decode := func(text string) []byte {
		raw, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if in.Kind == "compress" {
		packet, err := NewPacket(NewAddress(in.Target), NewAddress(1), VerbRemoteTrace)
		if err != nil {
			t.Fatal(err)
		}
		if err = packet.Append(decode(in.Wire)...); err != nil {
			t.Fatal(err)
		}
		if err = packet.Compress(); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(packet.Bytes())
	}
	if in.Kind == "uncompress" {
		p, err := ParsePacket(decode(in.Wire))
		if err != nil {
			t.Fatal(err)
		}
		if err = p.Uncompress(); err != nil {
			t.Fatal(err)
		}
		return []any{p.Destination().Uint64(), p.Source().Uint64(), uint8(p.Verb()), hex.EncodeToString(p.Payload())}
	}
	global := NewAddress(in.Target)
	local := NewAddress(1)
	origin := NewAddress(in.Source)
	id := in.Network
	net := newNetwork(id)
	net.Config.RemoteTraceTarget = NewAddress(in.NetworkTarget)
	net.Config.RemoteTraceLevel = in.NetworkLevel
	n := &Node{identity: Identity{address: local}, store: NewMemoryStore(), remoteTraceTarget: global,
		remoteTraceLevel: in.Level, networks: map[uint64]*Network{id: net},
		pendingRemoteTraces: make(map[Address][]pendingRemoteTrace)}
	for i, target := range in.MoreTargets {
		extra := newNetwork(uint64(i + 1))
		extra.Config.RemoteTraceTarget = NewAddress(target)
		n.networks[extra.ID] = extra
	}
	path := pathKey{localSocket: in.Socket, endpoint: netip.MustParseAddrPort(in.Remote)}
	peer := &peer{identity: Identity{address: origin}}
	packet, err := NewPacket(local, origin, Verb(in.Verb))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(packet.data, in.PacketID)
	packet.data[PacketFlagsOffset] = in.Hops
	frame := Frame{NetworkID: id, Source: NewMAC(0x112233445566), Destination: NewMAC(0xff0123456789), EtherType: EtherTypeIPv6, Payload: decode(in.Frame)}
	switch in.Kind {
	case "filter":
		decision := frameRuleDecision{ruleLog: decode(in.Log), capabilityRuleLog: decode(in.CapLog), super: in.Super}
		if in.Accept {
			decision.result = ruleAccept
		}
		if in.Redirect {
			decision.redirect = NewAddress(3)
		}
		if in.Capability != nil {
			decision.matchingCapability = true
			decision.matchingCapabilityID = *in.Capability
		}
		n.traceNetworkFilterLocked(net, frame, origin, NewAddress(in.Destination), in.Inbound, in.NoTee, decision)
	case "out":
		n.traceOutgoingFrameDropLocked(net, frame, in.Reason)
	case "in":
		n.traceIncomingFrameDropLocked(net, frame, path, packet, in.Reason)
	case "invalid":
		n.traceInvalidPacketLocked(in.Socket, path.endpoint, decode(in.Wire), in.Reason)
	case "auth":
		n.tracePacketAuthenticationFailureLocked(in.Socket, path.endpoint, packet, in.Reason)
	case "hello":
		n.traceDroppedHelloLocked(in.Socket, path.endpoint, packet, in.Reason)
	case "config":
		n.traceNetworkConfigRequestLocked(id, NewAddress(in.Destination))
	case "learn":
		n.tracePeerLearnedPathLocked(id, peer, path, in.PacketID)
	case "redirect":
		n.tracePeerRedirectedLocked(peer, path)
	case "credential":
		var info []uint64
		if in.Info != nil {
			info = []uint64{*in.Info}
		}
		n.traceCredentialRejectedLocked(net, CredentialType(in.CredentialType), 7, 1000, origin, in.Reason, info...)
	case "revocation":
		n.traceRevocationRejectedLocked(net, Revocation{ID: 9, Target: origin}, in.Reason)
	case "denied":
		n.traceNetworkAccessDeniedLocked(net, path, packet)
	case "reset":
		n.traceSurfaceResetLocked(peer, path.endpoint, netip.MustParseAddrPort(in.Local), in.Scope)
	case "confirm":
		n.tracePeerConfirmingPathLocked(id, peer, path, in.PacketID, Verb(in.Verb))
	case "queue":
		for i := 0; i < in.Count; i++ {
			n.tracePeerLearnedPathLocked(id, peer, path, uint64(i))
		}
	default:
		t.Fatalf("unknown trace request %q", in.Kind)
	}
	messages := map[string][]string{}
	for target, queue := range n.pendingRemoteTraces {
		key := strconv.FormatUint(target.Uint64(), 10)
		for _, trace := range queue {
			messages[key] = append(messages[key], hex.EncodeToString(trace.data))
		}
	}
	return []any{n.traceRulesEnabledLocked(net), n.pendingRemoteTraceCountLocked(), messages}
}

func TestMahoroTraceOracle(t *testing.T) {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var input traceInput
		if err := dec.Decode(&input); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		if err := enc.Encode(input.run(t)); err != nil {
			t.Fatal(err)
		}
	}
}
