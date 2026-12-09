package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const responseHead = "HTTP/1.1 200 OK\r\nServer: loopback-fixture\r\n\r\n"

type httpCoverConn struct {
	net.Conn
	reader io.Reader
	sent   bool
}

func (c *httpCoverConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *httpCoverConn) Write(p []byte) (int, error) {
	if c.sent || len(p) == 0 {
		return c.Conn.Write(p)
	}
	n, err := c.Conn.Write(append([]byte(responseHead), p...))
	if n < len(responseHead) {
		return 0, err
	}
	c.sent = true
	return n - len(responseHead), err
}

func acceptHTTPCover(conn net.Conn, mode, param, protocol string, ivLen, targetLen int) (net.Conn, error) {
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	method := "GET"
	if mode == "http_post" {
		method = "POST"
	}
	path, ok := strings.CutPrefix(line, method+" /")
	path, ended := strings.CutSuffix(path, " HTTP/1.1\r\n")
	if !ok || !ended || len(path)%3 != 0 {
		return nil, fmt.Errorf("unexpected SSR HTTP request line")
	}
	prefix := make([]byte, 0, len(path)/3)
	for start := 0; start < len(path); start += 3 {
		escape := path[start : start+3]
		if escape[0] != '%' || strings.ToLower(escape) != escape {
			return nil, fmt.Errorf("unexpected SSR HTTP percent encoding")
		}
		octet, err := hex.DecodeString(escape[1:])
		if err != nil {
			return nil, err
		}
		prefix = append(prefix, octet[0])
	}
	switch {
	case ivLen > 0 && len(prefix) != ivLen:
		return nil, fmt.Errorf("expected IV-only path of %d bytes, got %d", ivLen, len(prefix))
	case ivLen == 0 && protocol == "origin" && len(prefix) != targetLen:
		return nil, fmt.Errorf("expected complete origin address in path")
	case ivLen == 0 && protocol != "origin" && (len(prefix) < 30 || len(prefix) > 94):
		return nil, fmt.Errorf("unexpected encoded prefix length %d", len(prefix))
	}
	hostLine, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	host, body, _ := strings.Cut(param, "#")
	if param == "" {
		host = "127.0.0.1"
	}
	port := conn.LocalAddr().(*net.TCPAddr).Port
	var hostOK bool
	for _, candidate := range strings.Split(host, ",") {
		if hostLine == "Host: "+candidate+":"+strconv.Itoa(port)+"\r\n" {
			hostOK = true
		}
	}
	if !hostOK {
		return nil, fmt.Errorf("unexpected SSR HTTP host")
	}
	if body == "" {
		err = verifyDefaultHeaders(reader, mode == "http_post")
	} else {
		body = strings.ReplaceAll(strings.ReplaceAll(body, "\n", "\r\n"), "\\n", "\r\n")
		want := body + "\r\n\r\n"
		data := make([]byte, len(want))
		_, err = io.ReadFull(reader, data)
		if err == nil && !bytes.Equal(data, []byte(want)) {
			err = fmt.Errorf("unexpected custom SSR HTTP headers")
		}
	}
	if err != nil {
		return nil, err
	}
	return &httpCoverConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(prefix), reader)}, nil
}

func verifyDefaultHeaders(reader *bufio.Reader, post bool) error {
	userAgent, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(userAgent, "User-Agent: Mozilla/") {
		return fmt.Errorf("missing SSR HTTP user-agent")
	}
	expected := "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
		"Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n"
	prefix := make([]byte, len(expected))
	if _, err := io.ReadFull(reader, prefix); err != nil || !bytes.Equal(prefix, []byte(expected)) {
		return fmt.Errorf("unexpected default SSR HTTP headers")
	}
	if post {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		line, err := reader.ReadString('\n')
		boundary, ok := strings.CutPrefix(line, "Content-Type: multipart/form-data; boundary=")
		boundary, ended := strings.CutSuffix(boundary, "\r\n")
		if err != nil || !ok || !ended || len(boundary) != 32 || strings.Trim(boundary, alphabet) != "" {
			return fmt.Errorf("unexpected SSR HTTP multipart boundary")
		}
	}
	const suffix = "DNT: 1\r\nConnection: keep-alive\r\n\r\n"
	tail := make([]byte, len(suffix))
	if _, err := io.ReadFull(reader, tail); err != nil || !bytes.Equal(tail, []byte(suffix)) {
		return fmt.Errorf("unexpected SSR HTTP header terminator")
	}
	return nil
}
