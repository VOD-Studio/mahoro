// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Added to a temporary Go module copy to reach unexported pathScope.
package zerotier

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
)

func TestPhysicalTransportPathScopes(t *testing.T) {
	f, err := os.Open(os.Getenv("ZT_SCOPE_INPUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out, err := os.Create(os.Getenv("ZT_SCOPE_OUTPUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	rows := json.NewDecoder(f)
	emit := json.NewEncoder(out)
	for rows.More() {
		var row struct {
			IP   string
			Size int
		}
		if err = rows.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.IP == "" || row.Size != 17 {
			continue
		}
		ip := netip.MustParseAddrPort(row.IP).Addr()
		if err = emit.Encode([]any{ip.String(), pathScope(ip)}); err != nil {
			t.Fatal(err)
		}
	}
}
