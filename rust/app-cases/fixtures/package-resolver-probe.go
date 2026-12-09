package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
)

func endpoint(address net.Addr) string {
	if address == nil || address.String() == "<nil>" {
		return ""
	}
	return address.String()
}

func main() {
	home := flag.String("d", "", "")
	file := flag.String("f", "", "")
	controller := flag.String("ext-ctl", "", "")
	secret := flag.String("secret", "", "")
	flag.Parse()
	C.SetHomeDir(*home)
	body, err := os.ReadFile(*file)
	if err != nil {
		panic(err)
	}
	if behavior := os.Getenv("MAHORO_TEST_PACKAGE_BEHAVIOR"); behavior != "none" {
		trace, err := os.OpenFile(os.Getenv("MAHORO_TEST_PACKAGE_TRACE"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			panic(err)
		}
		var mutex sync.Mutex
		process.DefaultPackageNameResolver = func(metadata *C.Metadata) (string, error) {
			mutex.Lock()
			err := json.NewEncoder(trace).Encode(map[string]any{
				"network":         metadata.NetWork.String(),
				"source":          metadata.SourceAddress(),
				"raw_source":      endpoint(metadata.RawSrcAddr),
				"raw_destination": endpoint(metadata.RawDstAddr),
				"process":         metadata.Process,
				"process_path":    metadata.ProcessPath,
				"uid":             metadata.Uid,
			})
			mutex.Unlock()
			if err != nil {
				return "", err
			}
			metadata.Uid = 42420
			switch behavior {
			case "error":
				return "", errors.New("package unavailable")
			case "empty":
				return "", nil
			default:
				return "com.example.fixture", nil
			}
		}
	}
	if err := hub.Parse(body, hub.WithExternalController(*controller), hub.WithSecret(*secret)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	select {}
}
