//go:build windows

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func openPipe(name string) (*os.File, error) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		file, err := os.OpenFile(name, os.O_RDWR, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return file, err
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func request(pipe *os.File, method, path, body string) (map[string]any, error) {
	req, err := http.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Origin", "https://pipe-panel.example")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if path == "/traffic" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	} else {
		req.Close = true
	}
	if err := req.Write(pipe); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(pipe)
	response, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	var data []byte
	if response.StatusCode == http.StatusSwitchingProtocols {
		if response.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
			return nil, errors.New("invalid websocket handshake")
		}
		data, err = textFrame(reader)
	} else {
		data, err = io.ReadAll(response.Body)
	}
	if err != nil {
		return nil, err
	}
	var value any = string(data)
	if json.Valid(data) {
		if err := json.Unmarshal(data, &value); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"status": response.StatusCode, "body": value,
		"origin": response.Header.Get("Access-Control-Allow-Origin"),
	}, nil
}

func textFrame(reader io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0x81 || header[1] > 126 {
		return nil, fmt.Errorf("unexpected websocket header %x", header)
	}
	length := int(header[1])
	if length == 126 {
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return nil, err
		}
		length = int(binary.BigEndian.Uint16(header[:]))
	}
	payload := make([]byte, length)
	_, err := io.ReadFull(reader, payload)
	return payload, err
}

func run(args []string) error {
	if len(args) != 2 && len(args) != 4 {
		return errors.New("expected <pipe> <security|method> [<path> <body>]")
	}
	pipe, err := openPipe(args[0])
	if err != nil {
		return err
	}
	defer pipe.Close()
	encode := json.NewEncoder(os.Stdout)
	if args[1] == "security" && len(args) == 2 {
		sd, err := windows.GetSecurityInfo(windows.Handle(pipe.Fd()), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		return encode.Encode(sd.String())
	}
	if len(args) != 4 {
		return errors.New("expected an HTTP method, path and body")
	}
	result, err := request(pipe, args[1], args[2], args[3])
	if err != nil {
		return err
	}
	return encode.Encode(result)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
