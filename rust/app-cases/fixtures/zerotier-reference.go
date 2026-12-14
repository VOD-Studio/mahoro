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
	var request struct{ Local, Peer, Message string }
	check(json.NewDecoder(os.Stdin).Decode(&request))
	local, peer := identity(request.Local), identity(request.Peer)
	message, err := hex.DecodeString(request.Message)
	check(err)
	key, err := local.Agree(peer)
	check(err)
	signature, err := local.Sign(message)
	check(err)
	results := map[string]string{
		"local": local.SecretString(), "peer": peer.PublicString(),
		"public": local.PublicString(), "wire": hex.EncodeToString(local.AppendBinary(nil, true)),
		"public_wire": hex.EncodeToString(local.AppendBinary(nil, false)),
		"agreement":   hex.EncodeToString(key[:]), "signature": hex.EncodeToString(signature[:]),
	}
	check(json.NewEncoder(os.Stdout).Encode(results))
}
