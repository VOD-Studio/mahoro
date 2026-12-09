package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/socks5"
)

const timeout = 5 * time.Second

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "echo" {
		serveEcho()
		return
	}
	proxy, tcpTarget, udpTarget, controller, secret, udpBind := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6]
	tcp, err := net.DialTimeout("tcp", proxy, timeout)
	check(err)
	defer tcp.Close()
	check(tcp.SetDeadline(time.Now().Add(timeout)))
	_, err = socks5.ClientHandshake(tcp, socks5.ParseAddr(tcpTarget), socks5.CmdConnect, nil)
	check(err)
	payload := []byte("process route")
	_, err = tcp.Write(payload)
	check(err)
	tcpReply := make([]byte, len(payload))
	_, err = io.ReadFull(tcp, tcpReply)
	check(err)
	if !bytes.Equal(tcpReply, payload) {
		panic(fmt.Sprintf("unexpected TCP echo %q", tcpReply))
	}

	peer, err := net.ResolveUDPAddr("udp", proxy)
	check(err)
	family := "udp4"
	if peer.IP.To4() == nil {
		family = "udp6"
	}
	udp, err := net.ListenUDP(family, &net.UDPAddr{IP: net.ParseIP(udpBind)})
	check(err)
	defer udp.Close()
	check(udp.SetDeadline(time.Now().Add(timeout)))
	address := socks5.ParseAddr(udpTarget)
	packet, err := socks5.EncodeUDPPacket(address, payload)
	check(err)
	_, err = udp.WriteToUDP(packet, peer)
	check(err)
	udpReply := make([]byte, 512)
	n, from, err := udp.ReadFromUDP(udpReply)
	check(err)
	source, data, err := socks5.DecodeUDPPacket(udpReply[:n])
	check(err)
	if from.String() != proxy || !bytes.Equal(source, address) || len(data) < 2 || !bytes.Equal(data[2:], payload) {
		panic(fmt.Sprintf("unexpected UDP echo %x from %s", udpReply[:n], from))
	}

	ports := map[string]int{"tcp": tcp.LocalAddr().(*net.TCPAddr).Port, "udp": udp.LocalAddr().(*net.UDPAddr).Port}
	check(json.NewEncoder(os.Stdout).Encode(connections(controller, secret, ports)))
}

func serveEcho() {
	local := net.IPv4(127, 0, 0, 1)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local})
	check(err)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local})
	check(err)
	httpListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local})
	check(err)
	// Reserve ports on the device before selecting daemon endpoints.
	mixed, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local})
	check(err)
	controller, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local})
	check(err)
	httpProxy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: local})
	check(err)
	check(json.NewEncoder(os.Stdout).Encode(map[string]int{
		"tcp": tcp.Addr().(*net.TCPAddr).Port, "udp": udp.LocalAddr().(*net.UDPAddr).Port,
		"http":  httpListener.Addr().(*net.TCPAddr).Port,
		"mixed": mixed.Addr().(*net.TCPAddr).Port, "controller": controller.Addr().(*net.TCPAddr).Port,
		"httpProxy": httpProxy.Addr().(*net.TCPAddr).Port,
	}))
	check(mixed.Close())
	check(controller.Close())
	check(httpProxy.Close())
	go func() {
		check(http.Serve(httpListener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})))
	}()
	go func() {
		for {
			stream, err := tcp.Accept()
			check(err)
			go func() {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}()
		}
	}()
	packet := make([]byte, 65537)
	for {
		n, from, err := udp.ReadFromUDP(packet[2:])
		check(err)
		binary.BigEndian.PutUint16(packet[:2], uint16(from.Port))
		_, err = udp.WriteToUDP(packet[:n+2], from)
		check(err)
	}
}

func connections(controller, secret string, ports map[string]int) map[string]json.RawMessage {
	type entry struct {
		Metadata struct {
			Network    string `json:"network"`
			SourcePort string `json:"sourcePort"`
		} `json:"metadata"`
	}
	req, err := http.NewRequest("GET", controller+"/connections", nil)
	check(err)
	req.Header.Set("Authorization", "Bearer "+secret)
	client := &http.Client{Timeout: timeout}
	found := make(map[string]json.RawMessage)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := client.Do(req)
		check(err)
		if response.StatusCode != 200 {
			response.Body.Close()
			panic(response.Status)
		}
		var snapshot struct {
			Connections []json.RawMessage `json:"connections"`
		}
		err = json.NewDecoder(response.Body).Decode(&snapshot)
		response.Body.Close()
		check(err)
		for _, raw := range snapshot.Connections {
			var connection entry
			check(json.Unmarshal(raw, &connection))
			network := connection.Metadata.Network
			if port, ok := ports[network]; ok && fmt.Sprint(port) == connection.Metadata.SourcePort {
				found[network] = raw
			}
		}
		if len(found) == len(ports) {
			return found
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic(fmt.Sprintf("connections for ports %v were missing from %v", ports, found))
}
