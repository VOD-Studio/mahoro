// Add this file to go test -c alongside tun-platform-parity_test.go only for
// a private Wine prefix with no Wintun driver, in an isolated Linux netns.
package tun_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestMissingWintun(t *testing.T) {
	if err := syscall.NewLazyDLL("ntdll.dll").NewProc("wine_get_version").Find(); err != nil {
		t.Skip("requires Wine without a driver")
	}
	if *original == "" || *build == "" || *frontDoor == "" {
		t.Fatal("supply all three executables")
	}
	for _, dir := range []string{filepath.Join(os.Getenv("WINDIR"), "System32"), filepath.Dir(*original), filepath.Dir(*build), filepath.Dir(*frontDoor)} {
		if _, err := os.Stat(filepath.Join(dir, "wintun.dll")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("requires a private test prefix without wintun.dll in %s", dir)
		}
	}
	c := failureCase{name: "missing-driver"}
	want := snapshot(t, *original, c)
	for _, binary := range []string{*build, *frontDoor} {
		if got := snapshot(t, binary, c); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", binary, got, want)
		}
	}
}
