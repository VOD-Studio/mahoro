//go:build ignore

package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/metacubex/mihomo/transport/vless/encryption"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: peer server <decryption> | peer client <addr> <encryption> <aes|chacha>\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		srv, err := encryption.NewServer(os.Args[2])
		if err != nil {
			panic(err)
		}
		defer srv.Close()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		defer ln.Close()
		fmt.Println(ln.Addr().String())
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				enc, err := srv.Handshake(c, nil)
				if err != nil {
					fmt.Fprintf(os.Stderr, "server handshake error: %v\n", err)
					return
				}
				_, _ = io.Copy(enc, enc)
			}(raw)
		}
	case "client":
		addr := os.Args[2]
		encStr := os.Args[3]
		useAES := os.Args[4] == "aes"
		encryption.HasAESGCMHardwareSupport = useAES
		cli, err := encryption.NewClient(encStr)
		if err != nil {
			panic(err)
		}
		for pass := 0; pass < 2; pass++ {
			raw, err := net.Dial("tcp", addr)
			if err != nil {
				panic(err)
			}
			enc, err := cli.Handshake(raw)
			if err != nil {
				panic(err)
			}
			payload := make([]byte, 32768)
			for i := range payload {
				payload[i] = byte((i*37 + pass*13) % 251)
			}
			errCh := make(chan error, 1)
			go func() {
				_, err := enc.Write(payload)
				if err == nil {
					if cw, ok := raw.(interface{ CloseWrite() error }); ok {
						err = cw.CloseWrite()
					}
				}
				errCh <- err
			}()
			echoed := make([]byte, len(payload))
			if _, err := io.ReadFull(enc, echoed); err != nil {
				panic(err)
			}
			if err := <-errCh; err != nil {
				panic(err)
			}
			if !bytes.Equal(echoed, payload) {
				panic("echo mismatch")
			}
			_ = enc.Close()
		}
	default:
		os.Exit(2)
	}
}
