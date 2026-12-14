// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Compiled only into a disposable copy of the pinned module by the fixture.
package zerotier

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
)

type bondInput struct {
	Kind, Text, Payload string
	Code, Verb          uint8
	EtherType           uint16
	Options             BondingOptions
	Method, Mode        *uint8
}

func (in bondInput) run(t *testing.T) any {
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
		t.Fatalf("unknown probe %q", in.Kind)
		return nil
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestMahoroBondingOracle(t *testing.T) {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var input bondInput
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
