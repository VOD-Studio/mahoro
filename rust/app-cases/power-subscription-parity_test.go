// Run go test -v ../../rust/app-cases/power-subscription-parity_test.go
// from reference/mihomo. This does not change the host's power state.
package power_test

import (
	"errors"
	"runtime"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/power"
)

func TestPowerEvents(t *testing.T) {
	for event, want := range map[power.Type]string{
		power.SUSPEND: "SUSPEND", power.RESUME: "RESUME",
		power.RESUMEAUTOMATIC: "RESUMEAUTOMATIC", 255: "",
	} {
		if event.String() != want {
			t.Fatalf("%d = %q, want %q", event, event.String(), want)
		}
	}
	stop, err := power.NewEventListener(func(event power.Type) {})
	if runtime.GOOS != "windows" {
		if stop != nil || err == nil || err.Error() != "not support on this platform" {
			t.Fatalf("unexpected registration, error %v", err)
		}
		return
	}
	if err != nil {
		// The pinned code tests LazyProc.Call's third result, even when
		// GetLastError is zero. Record that distinction from a Win32 failure.
		if stop == nil && errors.Is(err, syscall.Errno(0)) {
			t.Logf("pinned listener returned zero last error as a failure: %v", err)
			return
		}
		t.Fatal(err)
	}
	if stop == nil {
		t.Fatal("no unregister function")
	}
	stop()
	t.Log("power notification registered and unregistered")
}
