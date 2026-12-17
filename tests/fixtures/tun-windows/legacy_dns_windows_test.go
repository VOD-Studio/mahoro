// Add this file to internal/winipcfg in a private copy of the pinned sing-tun.
// Use that copy in a temporary Mihomo modfile. Build with GOOS=windows
// GOARCH=amd64 go test -vet=off -c github.com/metacubex/sing-tun/internal/winipcfg.
// In a disposable Wine prefix and network namespace with a dummy 198.19.251.1/24
// adapter, run only MAHORO_PRIVATE_WINE=1 wine probe.exe -test.v
// -test.run '^TestWindowsLegacyDomainFixture$'. The dependency's other tests
// include operations on real interfaces and must not run here.
package winipcfg

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsLegacyDomainFixture(t *testing.T) {
	if os.Getenv("MAHORO_PRIVATE_WINE") != "1" || syscall.NewLazyDLL("ntdll.dll").NewProc("wine_get_version").Find() != nil {
		t.Skip("requires a dedicated Wine prefix")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var index int
	for _, adapter := range interfaces {
		addresses, err := adapter.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			if address.String() == "198.19.251.1/24" {
				index = adapter.Index
			}
		}
	}
	if index == 0 {
		t.Fatal("missing private adapter")
	}
	luid, err := LUIDFromIndex(uint32(index))
	if err != nil {
		t.Fatal(err)
	}
	guid, err := luid.GUID()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("dummy index=%d GUID=%v", index, guid)

	// All fixture data stays below a new user key. Redirect the predefined
	// handle inside this process before calling the original helper.
	name := fmt.Sprintf("Software\\MahoroTest-%d", os.Getpid())
	root, existing, err := registry.CreateKey(registry.CURRENT_USER, name, registry.ALL_ACCESS)
	if existing || err != nil {
		t.Fatalf("new private root: %v %v", existing, err)
	}
	defer root.Close()
	const services = "SYSTEM\\CurrentControlSet\\Services\\"
	create := func(path string) registry.Key {
		key, existed, err := registry.CreateKey(root, services+path, registry.ALL_ACCESS)
		if err != nil || existed {
			t.Fatalf("new key %q: %v %v", path, existed, err)
		}
		t.Cleanup(func() { key.Close() })
		return key
	}
	adapter := create(fmt.Sprintf("Tcpip\\Parameters\\Adapters\\%v", guid))
	paths := []string{fmt.Sprintf("Tcpip\\Parameters\\Interfaces\\%v", guid), fmt.Sprintf("Tcpip6\\Parameters\\Interfaces\\%v", guid)}
	selected, sibling := create(paths[0]), create(paths[1])
	if err := adapter.SetStringsValue("IpConfig", paths); err != nil {
		t.Fatal(err)
	}
	for _, key := range []registry.Key{selected, sibling} {
		if err := key.SetStringValue("Domain", "fixture.test"); err != nil {
			t.Fatal(err)
		}
		if err := key.SetStringValue("NameServer", "198.19.251.2"); err != nil {
			t.Fatal(err)
		}
	}
	marker := fmt.Sprintf("Mahoro-Wine-%d", os.Getpid())
	if err := root.SetStringValue(marker, name); err != nil {
		t.Fatal(err)
	}

	redirect := syscall.NewLazyDLL("advapi32.dll").NewProc("RegOverridePredefKey")
	if err := redirect.Find(); err != nil {
		t.Fatal(err)
	}
	if result, _, _ := redirect.Call(uintptr(registry.LOCAL_MACHINE), uintptr(root)); result != 0 {
		t.Fatalf("redirect: %v", result)
	}
	defer redirect.Call(uintptr(registry.LOCAL_MACHINE), 0)
	if got, _, err := registry.LOCAL_MACHINE.GetStringValue(marker); err != nil || got != name {
		t.Fatalf("private registry unavailable: %q %v", got, err)
	}
	if err := luid.fallbackSetDNSDomain(""); err != nil {
		t.Fatal(err)
	}
	for key, expected := range map[registry.Key]string{selected: "", sibling: "fixture.test"} {
		if got, _, err := key.GetStringValue("NameServer"); err != nil || got != "198.19.251.2" {
			t.Fatalf("unexpected nameserver=%q err=%v", got, err)
		}
		got, _, err := key.GetStringValue("Domain")
		if err != nil || got != expected {
			t.Fatalf("domain=%q want=%q err=%v", got, expected, err)
		}
	}
	if err := adapter.SetStringsValue("IpConfig", []string{}); err != nil {
		t.Fatal(err)
	}
	if err := luid.fallbackSetDNSDomain(""); err == nil || err.Error() != "No TCP/IP interfaces found on adapter" {
		t.Fatalf("unexpected empty IpConfig: %v", err)
	}
	t.Log("first interface cleared, second and both name servers retained, empty list rejected")
}
