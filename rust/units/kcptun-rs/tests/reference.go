package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/metacubex/kcp-go"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/kcptun"
)

const conversation = 0xf172a93c

type configCase struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Output kcptun.Config   `json:"output"`
}

func configVector(name, input string) configCase {
	var config kcptun.Config
	if err := json.Unmarshal([]byte(input), &config); err != nil {
		panic(err)
	}
	config.FillDefaults()
	return configCase{name, json.RawMessage(input), config}
}

type wireSegment struct {
	Conversation    uint32 `json:"conversation"`
	Command         string `json:"command"`
	Fragment        uint8  `json:"fragment"`
	ReceivingWindow uint16 `json:"receiving_window"`
	Timestamp       uint32 `json:"timestamp"`
	Sequence        uint32 `json:"sequence"`
	Unacknowledged  uint32 `json:"unacknowledged"`
	Payload         string `json:"payload"`
}

func segment(command string, window uint16, timestamp, sequence, unacknowledged uint32, payload []byte) wireSegment {
	return wireSegment{conversation, command, 0, window, timestamp, sequence, unacknowledged, hex.EncodeToString(payload)}
}

type wireCase struct {
	Name     string        `json:"name"`
	Datagram string        `json:"datagram"`
	Segments []wireSegment `json:"segments"`
}

func wireVector(name string, datagram []byte, segments ...wireSegment) wireCase {
	return wireCase{name, hex.EncodeToString(datagram), segments}
}

type endpoint struct {
	session *kcp.KCP
	packets [][]byte
}

func newEndpoint(window int) *endpoint {
	peer := new(endpoint)
	peer.session = kcp.NewKCP(conversation, func(packet []byte, size int) {
		peer.packets = append(peer.packets, bytes.Clone(packet[:size]))
	})
	peer.session.WndSize(32, window)
	peer.session.NoDelay(1, 10, 2, 1)
	return peer
}

func (peer *endpoint) send(payload []byte) {
	if peer.session.Send(payload) != 0 {
		panic("KCP send failed")
	}
}

func (peer *endpoint) input(packet []byte) {
	if peer.session.Input(packet, kcp.IKCP_PACKET_REGULAR, true) != 0 {
		panic("KCP rejected peer output")
	}
}

func (peer *endpoint) receive(expected []byte) {
	payload := make([]byte, len(expected))
	if size := peer.session.Recv(payload); size != len(expected) || !bytes.Equal(payload, expected) {
		panic("KCP payload mismatch")
	}
}

func (peer *endpoint) takePacket() []byte {
	deadline := time.Now().Add(3 * time.Second)
	for len(peer.packets) == 0 && time.Now().Before(deadline) {
		peer.session.Update()
		if len(peer.packets) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if len(peer.packets) != 1 {
		panic("expected exactly one KCP packet")
	}
	packet := peer.packets[0]
	peer.packets = peer.packets[:0]
	return packet
}

func timestamp(packet []byte) uint32 {
	// The pinned state machine supplies its monotonic clock directly.
	return binary.LittleEndian.Uint32(packet[8:12])
}

func wireVectors() []wireCase {
	const clientWindow = 0x1234
	client := newEndpoint(clientWindow)
	server := newEndpoint(1)
	request := []byte{0, 1, 0x7f, 0x80, 0xff, 'k', 'c', 'p'}
	response := []byte("KCP window is open")
	followup := []byte("next request")

	client.send(request)
	push := client.takePacket()
	server.input(push)
	ack := server.takePacket()
	client.input(ack)

	// Holding the first request fills the receive window and prompts a probe.
	ask := client.takePacket()
	server.input(ask)
	server.receive(request)
	server.send(response)
	tellAndPush := server.takePacket()
	client.input(tellAndPush)
	responseAck := client.takePacket()
	client.receive(response)
	server.input(responseAck)

	client.send(followup)
	nextPush := client.takePacket()
	server.input(nextPush)
	nextAck := server.takePacket()
	server.receive(followup)
	client.input(nextAck)
	if client.session.WaitSnd() != 0 || server.session.WaitSnd() != 0 {
		panic("KCP exchange left data unacknowledged")
	}

	responseTimestamp := timestamp(tellAndPush[kcp.IKCP_OVERHEAD:])
	return []wireCase{
		wireVector("client-push", push, segment("push", clientWindow, timestamp(push), 0, 0, request)),
		wireVector("server-zero-window-ack", ack, segment("ack", 0, timestamp(push), 0, 1, nil)),
		wireVector("client-window-ask", ask, segment("window-ask", clientWindow, 0, 0, 0, nil)),
		wireVector("server-window-tell-and-push", tellAndPush,
			segment("window-tell", 1, 0, 0, 1, nil), segment("push", 1, responseTimestamp, 0, 1, response)),
		wireVector("client-response-ack", responseAck, segment("ack", clientWindow-1, responseTimestamp, 0, 1, nil)),
		wireVector("client-next-push", nextPush, segment("push", clientWindow, timestamp(nextPush), 1, 1, followup)),
		wireVector("server-next-ack", nextAck, segment("ack", 0, timestamp(nextPush), 1, 2, nil)),
	}
}

func main() {
	// Capture the normalized values separately from Go's timestamped logging.
	log.SetLevel(log.ERROR)
	configs := []configCase{configVector("default", `{}`)}
	for _, mode := range []string{"normal", "fast", "fast2", "fast3", "FAST"} {
		configs = append(configs, configVector(mode, `{"mode":"`+mode+`","nodelay":1,"interval":47,"resend":4,"nc":0}`))
	}
	configs = append(configs,
		configVector("manual-default-interval", `{"mode":"manual"}`),
		configVector("explicit-options", `{
			"key":"fixture-key","crypt":"aes-128-gcm","mode":"manual","conn":3,
			"autoexpire":900,"scavengettl":50,"mtu":1280,"ratelimit":1500,"sndwnd":64,
			"rcvwnd":256,"datashard":5,"parityshard":2,"dscp":8,"nocomp":true,
			"acknodelay":true,"nodelay":1,"interval":27,"resend":4,"nc":1,
			"sockbuf":65536,"smuxver":3,"smuxbuf":16384,"framesize":4096,
			"streambuf":8192,"keepalive":4
		}`),
	)
	result := struct {
		Configs []configCase `json:"configs"`
		Wires   []wireCase   `json:"wires"`
	}{configs, wireVectors()}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		panic(err)
	}
}
