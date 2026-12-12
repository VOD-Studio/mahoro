package openvpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestMahoroDataEpochsReference(t *testing.T) {
	fmt.Println("GO_DATA_EPOCHS_BEGIN")
	for _, cipher := range []string{CipherAES128GCM, CipherAES128CBC} {
		for _, window := range []time.Duration{time.Hour, 5 * time.Second} {
			recordMahoroDataEpochs(t, cipher, window)
		}
	}
	fmt.Println("GO_DATA_EPOCHS_END")
}

func recordMahoroDataEpochs(t *testing.T, cipher string, window time.Duration) {
	t.Helper()
	clientIO, serverIO := newMemoryPacketPair()
	client, err := newTestClient(&ClientConfig{Username: "fixture", Password: "fixture", TransitionWindow: window}, clientIO)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	channel := func(id, send, receive uint8) *DataChannel {
		keys := &KeyMaterial{
			SendCipherKey: bytes.Repeat([]byte{send}, 16), RecvCipherKey: bytes.Repeat([]byte{receive}, 16),
			SendHMACKey: bytes.Repeat([]byte{send + 0x20}, maxHMACKeyLength),
			RecvHMACKey: bytes.Repeat([]byte{receive + 0x20}, maxHMACKeyLength),
		}
		data, err := NewDataChannel(keys, cipher, AuthSHA256, 7, id)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	peers := make(map[uint8]*DataChannel)
	peer := func(id uint8) *DataChannel {
		if peers[id] == nil {
			peers[id] = channel(id, id+0x20, id+0x10)
		}
		return peers[id]
	}
	stage := func(age int) {
		accepted := time.Now().Add(-time.Duration(age) * time.Second)
		client.stageRetiringWindow(client.retiringWindowDeadline(&ControlPacket{receivedAt: accepted}))
		fmt.Printf("stage\t%d\n", age)
	}
	install := func(id uint8) {
		client.installDataChannel(channel(id, id+0x10, id+0x20))
		fmt.Printf("install\t%d\n", id)
	}
	body := []byte{0x45, 0, 0, 20}
	send := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		err := client.writeDataPacket(ctx, body, false)
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Println("send\tpaused")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		wire, err := serverIO.ReadPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, id := parseOpcodeKeyID(wire[0])
		decoded, err := peer(id).Decrypt(wire)
		if err != nil || !bytes.Equal(decoded, body) {
			t.Fatalf("receive client data key %d: %v", id, err)
		}
		fmt.Printf("send\t%d\n", id)
	}
	receive := func(id uint8) {
		wire, err := peer(id).Encrypt(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.decryptDataPacket(wire); err != nil {
			fmt.Printf("receive\t%d\trejected\n", id)
		} else {
			fmt.Printf("receive\t%d\taccepted\n", id)
		}
	}
	fmt.Printf("profile\t%s\t%d\n", cipher, int(window/time.Second))
	install(0)
	if window == time.Hour {
		stage(1)
		install(1)
		send()
		receive(0)
		send()
		receive(1)
		send()
		receive(0)
		stage(61)
		install(2)
		send()
		receive(0)
		receive(1)
	} else {
		stage(6)
		send()
		receive(0)
		install(1)
		send()
		receive(0)
		receive(1)
	}
}
