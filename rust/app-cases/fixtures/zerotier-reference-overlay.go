// Test-only accessors compiled into the pinned Go library through -overlay.
package zerotier

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"
)

func MahoroSplitPacket(packet []byte, mtu int) ([][]byte, error) {
	var pieces [][]byte
	n := Node{sender: WireSenderFunc(func(_ int64, _ netip.AddrPort, data []byte) error {
		pieces = append(pieces, data)
		return nil
	})}
	_, err := n.sendWirePacketViaPathLocked(pathKey{}, packet, mtu)
	return pieces, err
}

func mustSign(id Identity, body []byte) [SignatureSize]byte {
	signature, err := id.Sign(body)
	if err != nil {
		panic(err)
	}
	return signature
}

func MahoroCredentials(issuer, member Identity) map[string]string {
	nwid := (issuer.Address().Uint64() << 24) | 42
	com := CertificateOfMembership{SignedBy: issuer.Address(), Qualifiers: []COMQualifier{{0, 100, 5}, {1, nwid, 0}, {2, member.Address().Uint64(), ^uint64(0)}}}
	hash := member.publicKeyHash()
	for i := 0; i < 4; i++ {
		com.Qualifiers = append(com.Qualifiers, COMQualifier{uint64(i + 3), binary.BigEndian.Uint64(hash[i*8:]), ^uint64(0)})
	}
	com.Signature = mustSign(issuer, com.signedData())
	legacy := fmt.Sprintf("1:%x:%s:%x", com.signedData(), com.SignedBy, com.Signature)
	com, err := parseCertificateOfMembershipString(legacy)
	if err != nil || !com.Verify(issuer) || !com.AgreesWith(com, member) {
		panic("membership")
	}
	tag := Tag{NetworkID: nwid, Timestamp: 100, ID: 12, Value: 45, IssuedTo: member.Address(), SignedBy: issuer.Address()}
	tag.Signature = mustSign(issuer, tag.signedData())
	coo := CertificateOfOwnership{NetworkID: nwid, Timestamp: 100, ID: 13, Flags: 9, IssuedTo: member.Address(), SignedBy: issuer.Address(),
		Things: []OwnershipThing{{OwnershipThingMAC, [16]byte{2, 3, 4, 5, 6, 7}}, {OwnershipThingIPv4, [16]byte{192, 0, 2, 103}}, {OwnershipThingIPv6, netip.MustParseAddr("2001:db8::1").As16()}}}
	coo.Signature = mustSign(issuer, coo.signedData())
	rev := Revocation{ID: 14, NetworkID: nwid, Type: CredentialTypeTag, CredentialID: 12, Threshold: 100, Flags: 1, Target: member.Address(), SignedBy: issuer.Address()}
	rev.Signature = mustSign(issuer, rev.signedData())
	cap := Capability{NetworkID: nwid, Timestamp: 100, ID: 15, MaxCustodyChainLength: 2, Rules: []NetworkRule{{0x23, []byte{8, 0}}, {1, nil}}}
	cap.Custody = []CapabilityCustody{{To: member.Address(), From: issuer.Address(), Signature: mustSign(issuer, cap.signedData())},
		{To: member.Address(), From: member.Address(), Signature: mustSign(member, cap.signedData())}}
	if !tag.Verify(issuer) || !coo.Verify(issuer) || !rev.Verify(issuer) || !cap.Verify(func(address Address) (Identity, bool) {
		switch address {
		case issuer.Address():
			return issuer, true
		case member.Address():
			return member, true
		}
		return Identity{}, false
	}) {
		panic("fixture credential verification")
	}
	return map[string]string{"membership": hex.EncodeToString(com.Bytes()), "legacy": legacy, "tag": hex.EncodeToString(tag.appendBinary(nil)),
		"ownership": hex.EncodeToString(coo.appendBinary(nil)), "revocation": hex.EncodeToString(rev.appendBinary(nil)), "capability": hex.EncodeToString(cap.appendBinary(nil))}
}

func MahoroConfig(issuer, member Identity) map[string]string {
	raw := MahoroCredentials(issuer, member)
	nwid := (issuer.Address().Uint64() << 24) | 42
	var data []byte
	for key, value := range map[string]uint64{"nwid": nwid, "v": 7, "ts": 100, "r": 23, "id": member.Address().Uint64(), "mtu": 1200, "ml": 45, "ctmd": 90, "ssov": 1, "f": 6} {
		data, _ = appendDictionaryUint(data, key, value)
	}
	for key, name := range map[string]string{"C": "membership", "COO": "ownership", "CAP": "capability", "TAG": "tag"} {
		value, _ := hex.DecodeString(raw[name])
		data, _ = appendDictionaryEntry(data, key, value)
	}
	assigned := appendInetAddress(nil, netip.MustParseAddrPort("192.0.2.10:24"))
	assigned = appendInetAddress(assigned, netip.MustParseAddrPort("[2001:db8::10]:64"))
	data, _ = appendDictionaryEntry(data, "I", assigned)
	route := appendInetAddress([]byte{0}, netip.MustParseAddrPort("192.0.2.1:0"))
	data, _ = appendDictionaryEntry(data, "RT", append(route, 0, 1, 0, 2))
	dns := make([]byte, 128)
	copy(dns, "private.invalid")
	dns = appendInetAddress(dns, netip.MustParseAddrPort("[2001:db8::53]:5353"))
	data, _ = appendDictionaryEntry(data, "DNS", append(dns, 0, 0, 0))
	data, _ = appendDictionaryEntry(data, "ssoe", []byte("1"))
	data, _ = appendDictionaryEntry(data, "n", []byte("a=b\nc"))
	data, _ = appendDictionaryEntry(data, "R", []byte{37, 2, 8, 0, 1, 0})
	config, err := ParseNetworkConfig(data)
	if err != nil || config.SSOProvider != "default" || config.MTU != 1280 || len(config.Assigned) != 2 || len(config.DNSServers) != 1 || len(config.Routes) != 1 || len(config.Tags) != 1 || len(config.Capabilities) != 1 {
		panic("config")
	}
	result := map[string]string{"dictionary": hex.EncodeToString(data)}
	meta, err := buildNetworkConfigMetadata()
	if err != nil {
		panic(err)
	}
	result["metadata"] = hex.EncodeToString(meta)
	legacy := fmt.Sprintf("nwid=%016x\nid=%s\nv4s=192.0.2.0/24,192.0.2.10/24\nv6s=2001:db8::10/64\ncom=%s\net=800,86dd\nab=1234567890\neb=1", nwid, member.Address(), raw["legacy"])
	config, err = ParseNetworkConfig([]byte(legacy))
	if err != nil || len(config.Rules) != 4 || len(config.Assigned) != 2 || config.Flags != 6 {
		panic("legacy")
	}
	result["legacy"] = legacy
	for i, off := range []int{0, len(data) / 2} {
		end := len(data)
		if i == 0 {
			end = len(data)/2 + 5
		}
		chunk := binary.BigEndian.AppendUint64(nil, nwid)
		chunk = binary.BigEndian.AppendUint16(chunk, uint16(end-off))
		chunk = append(chunk, data[off:end]...)
		chunk = binary.BigEndian.AppendUint64(append(chunk, 1), 123)
		chunk = binary.BigEndian.AppendUint32(chunk, uint32(len(data)))
		chunk = binary.BigEndian.AppendUint32(chunk, uint32(off))
		signature := mustSign(issuer, chunk)
		chunk = append(chunk, 1, 0, SignatureSize)
		result[fmt.Sprintf("chunk%d", i)] = hex.EncodeToString(append(chunk, signature[:]...))
	}
	return result
}

type MahoroRule struct {
	Data, Rules                     string
	EtherType                       uint16
	Inbound, Remote, Grant, Expired bool
}

func MahoroRules(issuer, member Identity, vectors []MahoroRule) []any {
	fixture := MahoroConfig(issuer, member)
	raw, _ := hex.DecodeString(fixture["dictionary"])
	cfg, err := ParseNetworkConfig(raw)
	if err != nil {
		panic(err)
	}
	result := make([]any, 0, len(vectors))
	for _, vector := range vectors {
		rules, _ := hex.DecodeString(vector.Rules)
		cfg.Rules, err = ParseNetworkRules(rules)
		if err != nil {
			panic(err)
		}
		cfg.Timestamp = 100
		if vector.Expired {
			cfg.Timestamp = 200
		}
		payload, _ := hex.DecodeString(vector.Data)
		frame := Frame{NetworkID: cfg.NetworkID, Source: NewMAC(0x020304050607), Destination: NewMAC(0xffffffffffff), EtherType: vector.EtherType, Payload: payload}
		ctx := frameRuleContext{inbound: vector.Inbound, traceRules: true, sourceZT: NewAddress(1), destinationZT: NewAddress(2), ownership: cfg.Ownership, localTags: cfg.Tags}
		if vector.Remote {
			ctx.remoteTags = cfg.Tags
		}
		if vector.Grant {
			ctx.capabilities = cfg.Capabilities
		}
		d := cfg.filterFrame(frame, ctx)
		result = append(result, []any{d.result, d.super, d.tee.Uint64(), d.teeLength, d.watch, d.redirect.Uint64(), d.qosBucket, hex.EncodeToString(d.ruleLog[:4]), d.matchingCapabilityID})
	}
	return result
}

func MahoroCache(id Identity) string {
	store := NewMemoryStore()
	n := Node{store: store}
	cached := peer{identity: id, protocol: 13, major: 1, minor: 16, revision: 2, paths: map[pathKey]*peerPathState{}}
	for i, addr := range []string{"[::1]:8888", "127.0.0.1:9090", "127.0.0.1:8080", "[::1]:8888"} {
		cached.paths[pathKey{int64(i), netip.MustParseAddrPort(addr)}] = &peerPathState{}
	}
	n.savePeerLocked(&cached)
	data, err := store.Get(peerCacheName(id.Address()))
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(data)
}

// MahoroExchange submits raw packets to a real reference leaf with a private
// world and captures its wire responses without opening a network socket.
// Supply only a freshly generated peer's public identity. An encrypted
// HELLO requires its receiver to have learned that identity beforehand.
func (n *Node) MahoroSeed(peer Identity) error {
	n.mu.Lock()
	defer n.unlockAndRunCallbacks()
	if err := n.addPeerLocked(peer, false); err != nil {
		return err
	}
	n.peers[peer.Address()].protocol = ProtocolVersion
	return nil
}

func MahoroExchange(local, peer, advertised Identity, inputs []string, known bool, network uint64) []string {
	result := []string{}
	remote := netip.MustParseAddrPort("192.0.2.2:1234")
	world := World{Type: WorldTypePlanet, ID: 42, Timestamp: 1, Roots: []WorldRoot{{Identity: local, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9993")}}}}
	var frames []Frame
	node, err := NewNode(NodeConfig{Identity: local, Planet: &world, OnFrame: func(frame Frame) { frames = append(frames, frame) }, Sender: WireSenderFunc(func(_ int64, _ netip.AddrPort, packet []byte) error {
		result = append(result, hex.EncodeToString(packet))
		return nil
	})})
	if err != nil {
		panic(err)
	}
	defer node.Close()
	if err := node.addPeerLocked(advertised, false); err != nil {
		panic(err)
	}
	if known {
		if err := node.addPeerLocked(peer, false); err != nil {
			panic(err)
		}
		node.peers[peer.Address()].protocol = ProtocolVersion
	}
	if network != 0 {
		if err := node.Join(network); err != nil {
			panic(err)
		}
		now := time.Now()
		node.addPeerPathLocked(node.peers[peer.Address()], pathKey{7, remote}, &peerPathState{lastReceive: now, priority: 1}, now)
	}
	for _, input := range inputs {
		wire, err := hex.DecodeString(input)
		if err != nil {
			panic(err)
		}
		if err = node.ProcessWirePacket(7, remote, wire, time.Now()); err != nil {
			panic(err)
		}
	}
	for _, frame := range frames {
		if err := node.SendFrame(network, frame.Source, frame.EtherType, frame.Payload); err != nil {
			panic(err)
		}
	}
	return result
}
