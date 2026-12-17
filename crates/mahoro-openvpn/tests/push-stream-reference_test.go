package openvpn

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestMahoroPushStreamReference(t *testing.T) {
	fixtures := []struct {
		Name   string
		Chunks []string
	}{
		{"continuation", []string{
			"AUTH_PEND",
			"ING,timeout 75\x00INFO_PRE,note\x00PUSH_REPLY,ifconfig 10.2.",
			"0.7 255.255.255.0,route 10.4.0.0 255.255.0.0,dhcp-option DNS 1.1.1.1," +
				"peer-id 42,data-ciphers AES-256-GCM:AES-128-GCM,redirect-gateway def1,push-continuation 2\x00",
			"PUSH_REPLY,ifconfig-ipv6 fd00::7/64,route 10.4.0.0 255.255.0.0,route-ipv6 fd01::/64," +
				"dhcp-option DNS 1.1.1.1,dhcp-option DNS 2001:db8::53,data-ciphers AES-128-GCM," +
				"cipher AES-128-GCM,block-ipv6,auth-token-user Zml4dHVyZQ==,auth-token fixture-token," +
				"push-continuation 1\x00INFO",
		}},
		{"pending-only", []string{
			"AUTH_PENDING\x00",
			"AUTH_PENDING,timeout 1000000000000000000000000000\x00",
			"AUTH_PENDING,timeout 0\x00",
			"PUSH_REPLY,ifconfig 10.2.0.8 255.255.255.0\x00",
		}},
		{"authentication-failure", []string{
			"AUTH_FA",
			"ILED,fixture\x00PUSH_REPLY,ifconfig 10.2.0.8 255.255.255.0\x00",
		}},
		{"server-closure", []string{"INFO,note\x00RESTART,fixture\x00"}},
	}
	var output []map[string]any
	for _, fixture := range fixtures {
		var buffer []byte
		var pending *PushReply
		for _, chunk := range fixture.Chunks {
			step := map[string]any{"name": fixture.Name, "chunk": hex.EncodeToString([]byte(chunk))}
			buffer = append(buffer, chunk...)
			if err := controlMessageError(buffer); err != nil {
				switch {
				case errors.Is(err, errAuthFailed):
					step["state"] = "auth"
				case errors.Is(err, errControlTerminated):
					step["state"] = "closed"
				default:
					t.Fatal(err)
				}
				output = append(output, step)
				break
			}
			reply, tail, complete := takePushReply(buffer)
			step["state"] = "pending"
			if reply != nil {
				pending = mergePushReply(pending, reply)
				buffer = append([]byte(nil), tail...)
			}
			if pushHasAuthPending(pending) {
				step["timeout"] = uint64(pending.AuthPendingTimeout / time.Second)
			}
			if complete {
				step["state"] = "ready"
				step["tail"] = hex.EncodeToString(tail)
				step["prefixes"], step["routes"], step["dns"] = pending.Prefixes, pending.Routes, pending.DNS
				step["peer"] = pending.PeerID
				step["ciphers"], step["cipher"] = pending.DataCiphers, pending.Cipher
				step["redirect"], step["block_ipv6"] = pending.Redirect, pending.BlockIPv6
				step["continuation"] = pending.PushContinuation
				step["token_user"], step["token"] = pending.AuthTokenUser, pending.AuthTokenPass
				pending = nil
			}
			output = append(output, step)
		}
	}
	encoded, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("GO_PUSH_STREAM_BEGIN\n%s\nGO_PUSH_STREAM_END\n", encoded)
}
