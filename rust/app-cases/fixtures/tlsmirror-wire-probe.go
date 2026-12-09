// Run as an overlaid test in the pinned tlsmirror package to exercise its private wire functions.
package tlsmirror

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"testing"
)

func TestTLSMirrorWireProbe(t *testing.T) {
	var primary, clientRandom, serverRandom [32]byte
	for i := range primary {
		primary[i] = byte(i)
		clientRandom[i] = byte(32 + i)
		serverRandom[i] = byte(64 + i)
	}
	for _, server := range []bool{false, true} {
		for _, explicit := range []bool{false, true} {
			for _, padding := range []bool{false, true} {
				for _, watermark := range []bool{false, true} {
					probeConversation(t, primary[:], clientRandom, serverRandom, server, explicit, padding, watermark)
				}
			}
		}
	}

	key, mask, err := deriveEncryptionKey(primary[:], clientRandom, serverRandom, ":c2s")
	probeOK(t, err)
	for _, sample := range []struct {
		name      string
		plaintext []byte
	}{
		{"zero-extension", packPadding([]byte("abc"), 7)},
		{"empty-payload", packPadding(nil, 1)},
		{"invalid-length", []byte{1, 0, 0, 0, 200}},
		{"missing-trailer", []byte{1, 2, 3}},
	} {
		sealer, err := newEncryptor(key, mask)
		probeOK(t, err)
		first := sealer.Seal(nil, sample.plaintext)
		next := sealer.Seal(nil, packPadding([]byte("following"), 0))
		unpacked, _ := unpackPadding(sample.plaintext)
		fmt.Printf("TLSMIRROR|padding|%s|%x|%x|%t|%x\n", sample.name, first, next, unpacked != nil, unpacked)
	}

	encoded := base64.StdEncoding.EncodeToString(primary[:])
	// Standard Go decoding accepts alternative trailing bits and CR/LF.
	for _, input := range []string{encoded, encoded[:10] + "\r\n" + encoded[10:],
		encoded[:42] + "9=", encoded[:43], "-_==", "", base64.StdEncoding.EncodeToString(primary[:31])} {
		key, err := DecodePrimaryKey(input)
		fmt.Printf("TLSMIRROR|primary|%x|%x|%s\n", input, key, probeError(err))
	}

	wire := []byte{22, 3, 3, 0, 3, 1, 2, 3}
	for _, input := range [][]byte{
		nil, wire[:2], wire[:5], wire[:7], wire,
		append(append([]byte(nil), wire...), 0xfa, 0x00),
		{23, 3, 3, 0, 1, 0xa0}, {22, 3, 4, 0, 0},
		{22, 2, 255, 0, 1, 0x01}, {22, 3, 3, 0x40, 0x01},
		{0xfa, 0x00, 0xff, 0, 0},
	} {
		inputReader := bufio.NewReader(bytes.NewReader(input))
		_, raw, err := readRecord(inputReader)
		fmt.Printf("TLSMIRROR|read|%x|%x|%s\n", input, raw, probeError(err))
		first, need, used, err := peekFirstHandshakeRecord(input)
		var encoded []byte
		if first != nil {
			encoded = probeRecord(t, first)
		}
		fmt.Printf("TLSMIRROR|peek|%x|%d|%d|%x|%s\n", input, need, used, encoded, probeError(err))
	}
	clientHello := append([]byte{1, 0, 0, 0, 3, 3}, clientRandom[:]...)
	for _, body := range [][]byte{clientHello[:37], clientHello, append([]byte{2}, clientHello[1:]...)} {
		random, err := parseClientRandom(body)
		fmt.Printf("TLSMIRROR|client|%x|%x|%s\n", body, random, probeError(err))
	}
	hello := append([]byte{2, 0, 0, 0, 3, 3}, serverRandom[:]...)
	for _, tail := range [][]byte{{1, 0x11, 0x13, 0x01}, {0, 0xc0, 0x2f}, {2, 0x11, 0x13}, {0, 0x13}} {
		body := append(append([]byte(nil), hello...), tail...)
		random, suite, err := parseServerHello(body)
		fmt.Printf("TLSMIRROR|server|%x|%x|%d|%s\n", body, random, suite, probeError(err))
	}
	probeEnrollment(t, primary[:], clientRandom, serverRandom)
}

func probeEnrollment(t *testing.T, key []byte, client, server [32]byte) {
	identifier, err := deriveEnrollmentServerIdentifier(key)
	probeOK(t, err)
	host, err := ServerIdentifierHost(key)
	probeOK(t, err)
	reqKey, err := deriveEnrollmentRequestKey(key, client, server)
	probeOK(t, err)
	request := marshalEnrollmentConfirmationReq(enrollmentConfirmationReq{
		serverIdentifier: identifier, clientRandom: client[:], serverRandom: server[:],
	})
	fmt.Printf("TLSMIRROR|enrollment-encode|%x|%s|%x|%x\n", identifier, host, reqKey, request)
	for _, data := range [][]byte{
		nil, request, request[:len(request)-1],
		append(bytes.Clone(request), 0x12, 0x01, 0xab),
		append(bytes.Clone(request), 0x13, 0x08, 0x01, 0x14),
		append(bytes.Clone(request), 0x13, 0x08, 0x01, 0x1c),
		{0x08, 0x7f, 0x18, 0x7f}, {0x00}, {0x0f}, {0x13}, {0x14},
		{0x1d, 1, 2, 3, 4}, {0x1d, 1, 2, 3},
		{0x21, 1, 2, 3, 4, 5, 6, 7, 8}, {0x21, 1, 2, 3},
	} {
		req, err := unmarshalEnrollmentConfirmationReq(data)
		fmt.Printf("TLSMIRROR|enrollment-request|%x|%x|%x|%s\n", data, req.clientRandom, req.serverRandom, probeError(err))
	}
	for _, data := range [][]byte{
		marshalEnrollmentConfirmationResp(false), marshalEnrollmentConfirmationResp(true),
		{0x08, 0x09}, {0x08, 0x01, 0x08, 0x00}, {0x08}, {0x00},
		{0x13, 0x08, 0x01, 0x14, 0x08, 0x01}, {0x0a, 0x01, 0x01}, {0x15, 1, 2, 3, 4},
		append([]byte{0x08}, bytes.Repeat([]byte{0x80}, 10)...),
		append([]byte{0x08}, bytes.Repeat([]byte{0x80}, 11)...),
		append(append([]byte{0x08}, bytes.Repeat([]byte{0x80}, 9)...), 0x03),
	} {
		enrolled, err := unmarshalEnrollmentConfirmationResp(data)
		fmt.Printf("TLSMIRROR|enrollment-response|%x|%t|%s\n", data, enrolled, probeError(err))
	}
}

func probeConversation(t *testing.T, key []byte, client, server [32]byte, isServer, explicit, padding, watermark bool) {
	cfg := Config{TransportLayerPadding: TransportLayerPadding{Enabled: padding}, SequenceWatermarkingEnabled: watermark}
	m := newMirrorConn(context.Background(), nil, nil, cfg, nil, nil, nil, nil)
	defer m.cancel()
	m.clientRandom, m.serverRandom = client, server
	m.clientRandomReady, m.serverRandomReady = true, true
	m.tls12Explicit = explicit
	close(m.explicitReady)
	close(m.c2sReady)
	close(m.s2cReady)
	c, err := newHiddenConn(context.Background(), m, key, isServer, cfg)
	probeOK(t, err)
	defer c.cancel()
	for _, action := range []struct {
		kind byte
		body []byte
	}{
		{recordTypeApplicationData, bytes.Repeat([]byte{0x10}, 22)},
		{0, []byte("first")},
		{recordTypeApplicationData, bytes.Repeat([]byte{0x22}, 24)},
		{recordTypeHandshake, bytes.Repeat([]byte{0x33}, 24)},
		{recordTypeApplicationData, []byte{0x44}},
		{0, []byte("second")},
		{recordTypeAlert, bytes.Repeat([]byte{0x55}, 20)},
		{0, []byte("following alert")},
	} {
		var original []byte
		var rec *record
		if action.kind == 0 {
			_, err := c.Write(action.body)
			probeOK(t, err)
			if isServer {
				rec = (<-m.s2cInsert).rec
			} else {
				rec = (<-m.c2sInsert).rec
			}
			original = action.body
		} else {
			rec = &record{recordType: action.kind, version: [2]byte{3, 3}, fragment: bytes.Clone(action.body)}
			original = probeRecord(t, rec)
		}
		m.fillExplicitNonce(rec, !isServer)
		dropped, err := c.handleOutboundRecordTx(rec)
		probeOK(t, err)
		if dropped {
			t.Fatal("reference dropped fixture record")
		}
		fmt.Printf("TLSMIRROR|record|%t|%t|%t|%t|%d|%x|%x\n",
			isServer, explicit, padding, watermark, action.kind, original, probeRecord(t, rec))
	}
}

func probeRecord(t *testing.T, rec *record) []byte {
	var data bytes.Buffer
	probeOK(t, writeRecord(bufio.NewWriter(&data), rec))
	return data.Bytes()
}

func probeError(err error) string {
	if err == nil {
		return ""
	}
	if err == io.EOF {
		return "EOF"
	}
	return err.Error()
}

func probeOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
