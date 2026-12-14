// Test-only accessors compiled into the pinned Go library through -overlay.
package zerotier

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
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
