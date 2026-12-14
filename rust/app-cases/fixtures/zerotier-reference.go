// Private differential fixture. Inputs and outputs use disposable identities.
package main

import (
	"encoding/hex"
	"encoding/json"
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
		Local, Peer, Message string
		Fragments            []struct {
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
