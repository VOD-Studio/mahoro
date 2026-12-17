// Starts the Realm transport from the pinned sing-quic module.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/metacubex/sing-quic/hysteria2/realm"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func punchMetadata(nonce, key string) realm.PunchMetadata {
	var metadata realm.PunchMetadata
	read := func(raw string, output []byte) {
		data, err := hex.DecodeString(raw)
		check(err)
		if len(data) != len(output) {
			check(fmt.Errorf("unexpected punch metadata length %d", len(data)))
		}
		copy(output, data)
	}
	read(nonce, metadata.Nonce[:])
	read(key, metadata.ObfuscationKey[:])
	return metadata
}

func main() {
	args := os.Args[1:]
	switch args[0] {
	case "encode":
		metadata := punchMetadata(args[1], args[2])
		for _, kind := range []byte{realm.PunchHello, realm.PunchAck} {
			packet, err := realm.EncodePunchPacket(kind, metadata)
			check(err)
			fmt.Println(hex.EncodeToString(packet))
		}
	case "decode":
		metadata := punchMetadata(args[1], args[2])
		for _, input := range args[3:] {
			packet, err := hex.DecodeString(input)
			check(err)
			kind, err := realm.DecodePunchPacket(packet, metadata)
			check(err)
			fmt.Println(kind)
		}
	case "stun":
		conn, err := net.ListenPacket("udp", args[1])
		check(err)
		defer conn.Close()
		servers := make([]netip.AddrPort, 0, len(args)-2)
		for _, value := range args[2:] {
			addr, err := netip.ParseAddrPort(value)
			check(err)
			servers = append(servers, addr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		observed, err := realm.Discover(ctx, conn, servers)
		check(err)
		check(json.NewEncoder(os.Stdout).Encode(observed))
	case "punch":
		conn, err := net.ListenPacket("udp", args[1])
		check(err)
		defer conn.Close()
		peer, err := netip.ParseAddrPort(args[2])
		check(err)
		metadata := punchMetadata(args[3], args[4])
		fmt.Println(conn.LocalAddr())
		result, err := realm.Punch(context.Background(), conn, []netip.AddrPort{peer}, metadata)
		check(err)
		fmt.Println(result.PeerAddr, result.Type)
	default:
		check(fmt.Errorf("unknown Realm probe mode %q", args[0]))
	}
}
