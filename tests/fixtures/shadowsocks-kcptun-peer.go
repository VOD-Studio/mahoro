// Build with the pinned Mihomo module. Its named Shadowsocks listener handles
// authentication and UoT behind this Kcptun server.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"

	"github.com/metacubex/mihomo/transport/kcptun"
)

func main() {
	bind := flag.String("bind", "127.0.0.1:0", "UDP endpoint")
	target := flag.String("forward", "", "local Shadowsocks TCP listener")
	var config kcptun.Config
	flag.StringVar(&config.Key, "key", "", "Kcptun key")
	flag.StringVar(&config.Crypt, "crypt", "", "Kcptun packet protection")
	flag.StringVar(&config.Mode, "mode", "", "Kcptun retransmission preset")
	flag.IntVar(&config.DataShard, "datashard", 0, "Kcptun data shards")
	flag.IntVar(&config.ParityShard, "parityshard", 0, "Kcptun parity shards")
	flag.IntVar(&config.FrameSize, "framesize", 0, "SMUX frame payload")
	flag.IntVar(&config.SmuxVer, "smuxver", 0, "SMUX protocol version")
	flag.IntVar(&config.SmuxBuf, "smuxbuf", 0, "SMUX session receive buffer")
	flag.IntVar(&config.StreamBuf, "streambuf", 0, "SMUX stream receive buffer option")
	flag.IntVar(&config.KeepAlive, "keepalive", 0, "SMUX keepalive interval")
	flag.BoolVar(&config.AckNodelay, "acknodelay", false, "Kcptun ACK no delay")
	flag.BoolVar(&config.NoComp, "nocomp", false, "Disable Snappy")
	flag.Parse()
	if *target == "" {
		log.Fatal("-forward is required")
	}

	udp, err := net.ListenPacket("udp", *bind)
	if err != nil {
		log.Fatal(err)
	}
	defer udp.Close()
	fmt.Println(udp.LocalAddr().String())
	server := kcptun.NewServer(config)
	if err := server.Serve(udp, func(stream net.Conn) {
		defer stream.Close()
		upstream, err := net.Dial("tcp", *target)
		if err != nil {
			return
		}
		defer upstream.Close()
		fmt.Printf("OPEN %s\n", stream.RemoteAddr())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, stream)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(stream, upstream)
		_ = stream.Close()
		<-done
	}); err != nil {
		log.Fatal(err)
	}
}
