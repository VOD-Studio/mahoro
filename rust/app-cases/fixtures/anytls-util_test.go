package util

import (
	"context"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func decodeSettingsHex(t *testing.T, value string) []byte {
	t.Helper()
	if value == "-" {
		return nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestMahoroAnyTLSUtilSettings(t *testing.T) {
	fixture, err := os.ReadFile(os.Getenv("MAHORO_ANYTLS_UTIL_SETTINGS"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(string(fixture)), "\n") {
		raw, want, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("invalid fixture line %d", i+1)
		}
		settings := StringMapFromBytes(decodeSettingsHex(t, raw))
		// The Go encoder visits its map in unspecified order.
		fields := strings.Split(string(settings.ToBytes()), "\n")
		slices.SortFunc(fields, func(a, b string) int {
			aKey, _, _ := strings.Cut(a, "=")
			bKey, _, _ := strings.Cut(b, "=")
			return strings.Compare(aKey, bKey)
		})
		if got := strings.Join(fields, "\n"); got != string(decodeSettingsHex(t, want)) {
			t.Errorf("fixture %d: got %x, want %s", i+1, got, want)
		}
	}
}

func TestMahoroAnyTLSUtilDeadline(t *testing.T) {
	fired := make(chan struct{}, 2)
	cancel := NewDeadlineWatcher(40*time.Millisecond, func() { fired <- struct{}{} })
	cancel()
	cancel()
	NewDeadlineWatcher(10*time.Millisecond, func() { fired <- struct{}{} })
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("deadline did not fire")
	}
	select {
	case <-fired:
		t.Fatal("cancelled timer or duplicate deadline fired")
	case <-time.After(60 * time.Millisecond):
	}
}

func TestMahoroAnyTLSUtilRoutine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fired := make(chan struct{}, 2)
	StartRoutine(ctx, 10*time.Millisecond, func() {
		select {
		case fired <- struct{}{}:
		default:
		}
	})
	for tick := 0; tick < 2; tick++ {
		select {
		case <-fired:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("periodic callback did not run")
		}
	}
	cancel()
	// Once asleep, the final callback observes cancellation after it runs.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	last := make(chan struct{}, 2)
	StartRoutine(ctx, 10*time.Millisecond, func() { last <- struct{}{} })
	select {
	case <-last:
	case <-time.After(time.Second):
		t.Fatal("cancelled routine did not deliver the scheduled callback")
	}
	select {
	case <-last:
		t.Fatal("cancelled routine called back again")
	case <-time.After(40 * time.Millisecond):
	}
}
