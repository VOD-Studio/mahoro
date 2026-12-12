package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/metacubex/mihomo/transport/openvpn"
)

type vector struct {
	Name         string   `json:"name"`
	Message      string   `json:"message"`
	Prefixes     []string `json:"prefixes"`
	Routes       []string `json:"routes"`
	DNS          []string `json:"dns"`
	PeerID       uint32   `json:"peer_id"`
	Redirect     bool     `json:"redirect"`
	BlockIPv6    bool     `json:"block_ipv6"`
	DataCiphers  []string `json:"data_ciphers"`
	Cipher       string   `json:"cipher"`
	Continuation int      `json:"continuation"`
	AuthUser     string   `json:"auth_user"`
	AuthToken    string   `json:"auth_token"`
}

func display[T fmt.Stringer](values []T) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		result = append(result, value.String())
	}
	return result
}

func main() {
	inputs := []struct{ name, message string }{
		{"dual-stack", "PUSH_REPLY,ifconfig 10.8.0.18 255.255.255.0,ifconfig-ipv6 fd7b:8201::18/64," +
			"route 192.0.2.9 255.255.255.0,route-ipv6 2001:db8:ff::9/64,dhcp-option DNS 10.8.0.1," +
			"dhcp-option DNS fd7b:8201::1,peer-id 325058,redirect-gateway def1,block-ipv6\x00"},
		{"point-to-point", "PUSH_REPLY,ifconfig 10.211.1.37 10.211.254.254,peer-id 16777215," +
			"route 198.51.100.2 255.255.255.255"},
		{"cipher-offers", "PUSH_REPLY,ifconfig 10.8.0.18 255.255.0.0,data-ciphers AES-256-GCM:AES-128-GCM," +
			"ncp-ciphers CHACHA20-POLY1305::AES-192-GCM,cipher AES-128-CBC"},
		{"rotated-token", "PUSH_REPLY,ifconfig 10.8.0.18 255.255.255.128," +
			"auth-token-user Zml4dHVyZQ==,auth-token fixture-replacement,auth-token fixture-final"},
		{"unpadded-user", "PUSH_REPLY,ifconfig-ipv6 2001:db8::19/64,auth-token-user Zml4dHVyZQ," +
			"auth-token new-fixture-token,dhcp-option DNS fe80::1%tun0"},
		{"token-without-user", "PUSH_REPLY,ifconfig 10.8.0.18 255.255.255.0,auth-token fixture-token"},
		{"intermediate", "PUSH_REPLY,ifconfig 10.8.0.18 255.255.255.0,push-continuation 2"},
		{"final", "PUSH_REPLY,ifconfig-ipv6 2001:db8::19/128,push-continuation 1"},
		{"unrecognized-options", "PUSH_REPLY, ,ifconfig 10.8.0.18 255.255.255.254," +
			"route-gateway 10.8.0.1,dhcp-option DOMAIN fixture.test,ping 10"},
	}

	result := make([]vector, 0, len(inputs))
	for _, input := range inputs {
		reply, err := openvpn.ParsePushReply(input.message)
		if err != nil {
			panic(err)
		}
		user, token, _ := reply.AuthToken()
		result = append(result, vector{
			Name:         input.name,
			Message:      input.message,
			Prefixes:     display(reply.Prefixes),
			Routes:       display(reply.Routes),
			DNS:          display(reply.DNS),
			PeerID:       reply.PeerID,
			Redirect:     reply.Redirect,
			BlockIPv6:    reply.BlockIPv6,
			DataCiphers:  append([]string{}, reply.DataCiphers...),
			Cipher:       reply.Cipher,
			Continuation: reply.PushContinuation,
			AuthUser:     user,
			AuthToken:    token,
		})
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		panic(err)
	}
}
