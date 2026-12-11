// Captures the exact request-target or :path before an HTTP parser can normalize it.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const rawQuery = "q=\xff x\""

type event struct {
	Kind    string `json:"kind"`
	Port    int    `json:"port,omitempty"`
	Target  []byte `json:"target,omitempty"`
	Referer []byte `json:"referer,omitempty"`
}

func respond(profile, path, referer string) (string, string) {
	if strings.HasPrefix(path, "/raw-query/session") {
		// Do not include fresh authorization bytes in the recorded request.
		emit(event{Kind: "request", Target: []byte("/raw-query/session")})
		if profile == "control" {
			return "302", "/rejected?q=a\tb"
		}
		return "302", "/audit?" + rawQuery + "#frag\ttrail"
	}
	emit(event{Kind: "request", Target: []byte(path), Referer: []byte(referer)})
	if strings.HasPrefix(path, "/audit?") {
		return "302", "/end"
	}
	return "409", ""
}

func emit(record event) {
	line, err := json.Marshal(record)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(line))
}

func h1(conn net.Conn, profile string) {
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	_, target, _ := strings.Cut(strings.TrimSuffix(line, " HTTP/1.1\r\n"), " ")
	var referer string
	for {
		line, err = reader.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" {
			break
		}
		key, val, _ := strings.Cut(line, ":")
		if strings.EqualFold(key, "referer") {
			referer = strings.TrimSpace(val)
		}
	}
	status, location := respond(profile, target, referer)
	fmt.Fprintf(conn, "HTTP/1.1 %s Fixture\r\n", status)
	if location != "" {
		fmt.Fprintf(conn, "Location: %s\r\n", location)
	}
	fmt.Fprint(conn, "Content-Length: 0\r\nConnection: close\r\n\r\n")
}

func h2(conn net.Conn, profile string) {
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if fr.WriteSettings() != nil {
		return
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			var referer string
			for _, field := range frame.RegularFields() {
				if field.Name == "referer" {
					referer = field.Value
				}
			}
			status, location := respond(profile, frame.PseudoValue("path"), referer)
			block.Reset()
			encoder.WriteField(hpack.HeaderField{Name: ":status", Value: status})
			if location != "" {
				encoder.WriteField(hpack.HeaderField{Name: "location", Value: location})
			}
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true})
		}
	}
}

func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: peer protocol profile cert.pem key.pem")
	}
	var listener net.Listener
	var err error
	serve := h1
	if os.Args[1] == "h2" {
		var cert tls.Certificate
		cert, err = tls.LoadX509KeyPair(os.Args[3], os.Args[4])
		if err != nil {
			log.Fatal(err)
		}
		listener, err = tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
		serve = h2
	} else {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		log.Fatal(err)
	}
	emit(event{Kind: "ready", Port: listener.Addr().(*net.TCPAddr).Port})
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(conn net.Conn) {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			serve(conn, os.Args[2])
		}(conn)
	}
}
