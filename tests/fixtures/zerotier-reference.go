// Private differential fixture. Inputs and outputs use disposable identities.
package main

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"

	zt "github.com/metacubex/zerotier-go"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func identity(text string) zt.Identity {
	var id zt.Identity
	var err error
	if text != "" {
		id, err = zt.ParseIdentity(text)
	} else {
		id, err = zt.GenerateIdentity()
	}
	check(err)
	check(id.Validate())
	return id
}

func main() {
	var request struct {
		Local, Peer, Message, Case string
		Rules                      []zt.MahoroRule
		Exchange                   []string
		Advertised                 string
		Network                    uint64
		Known                      bool
		Fragments                  []struct {
			Data string
			MTU  int
		}
		Packets []struct {
			Plain, Wire, Mode string
			Compress          bool
		}
	}
	check(json.NewDecoder(os.Stdin).Decode(&request))
	local, peer := identity(request.Local), identity(request.Peer)
	message, err := hex.DecodeString(request.Message)
	check(err)
	key, err := local.Agree(peer)
	check(err)
	signature, err := local.Sign(message)
	check(err)
	results := map[string]any{
		"local": local.SecretString(), "peer": peer.PublicString(),
		"public": local.PublicString(), "wire": hex.EncodeToString(local.AppendBinary(nil, true)),
		"public_wire": hex.EncodeToString(local.AppendBinary(nil, false)),
		"agreement":   hex.EncodeToString(key[:]), "signature": hex.EncodeToString(signature[:]),
	}
	if request.Case == "credentials" {
		results["credentials"] = zt.MahoroCredentials(local, peer)
	}
	if request.Case == "config" {
		results["config"] = zt.MahoroConfig(local, peer)
	}
	if len(request.Rules) > 0 {
		results["rules"] = zt.MahoroRules(local, peer, request.Rules)
	}
	if request.Case == "cache" {
		results["cache"] = zt.MahoroCache(peer)
	}
	if request.Case == "exchange" {
		results["exchange"] = zt.MahoroExchange(local, peer, identity(request.Advertised), request.Exchange, request.Known, request.Network)
	}
	if request.Case == "world" {
		builtin, err := zt.DefaultPlanet()
		check(err)
		encoded, err := builtin.Serialize()
		check(err)
		results["earth"] = hex.EncodeToString(encoded)
		for name, kind := range map[string]zt.WorldType{"planet": zt.WorldTypePlanet, "moon": zt.WorldTypeMoon} {
			world := zt.World{Type: kind, ID: 20261214, Timestamp: 1, UpdatesMustBeSignedBy: local.PublicKey(),
				Roots: []zt.WorldRoot{{Identity: peer, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9988"), netip.MustParseAddrPort("[::1]:9988")}}}}
			encoded, err := world.Serialize()
			check(err)
			results[name] = hex.EncodeToString(encoded)
			world.Timestamp++
			signed, err := world.AppendTo(nil, true)
			check(err)
			world.Signature, err = local.Sign(signed)
			check(err)
			update, err := world.Serialize()
			check(err)
			results[name+"_update"] = hex.EncodeToString(update)
		}
	}
	packets := make([]map[string]string, 0, len(request.Packets))
	for _, entry := range request.Packets {
		data, err := hex.DecodeString(entry.Plain)
		check(err)
		packet, err := zt.ParsePacket(data)
		check(err)
		field := packet.Clone()
		check(field.CryptField(key[:], zt.PacketPayloadOffset, len(field.Payload())))
		if entry.Compress {
			check(packet.Compress())
		}
		switch entry.Mode {
		case "plain":
			check(packet.Armor(key[:], false))
		case "salsa":
			check(packet.Armor(key[:], true))
		case "aes":
			check(packet.ArmorAES(key[:]))
		case "extended":
			check(packet.ArmorExtended(key[:], local))
		}
		encoded, err := hex.DecodeString(entry.Wire)
		check(err)
		opened, err := zt.ParsePacket(encoded)
		check(err)
		check(opened.DearmorWithIdentity(key[:], local))
		check(opened.Uncompress())
		packets = append(packets, map[string]string{
			"wire": hex.EncodeToString(packet.Bytes()), "field": hex.EncodeToString(field.Bytes()),
			"payload": hex.EncodeToString(opened.Payload()),
		})
	}
	results["packets"] = packets
	var fragments [][]string
	for _, vector := range request.Fragments {
		data, err := hex.DecodeString(vector.Data)
		check(err)
		pieces, err := zt.MahoroSplitPacket(data, vector.MTU)
		var encoded []string
		if err == nil {
			for _, piece := range pieces {
				encoded = append(encoded, hex.EncodeToString(piece))
			}
		}
		fragments = append(fragments, encoded)
	}
	results["fragments"] = fragments
	check(json.NewEncoder(os.Stdout).Encode(results))
}
