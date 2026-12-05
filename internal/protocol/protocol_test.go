package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTripAllMessageTypes(t *testing.T) {
	messages := []*Message{
		{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Host: "collector", Iface: "eth0", LinkType: 1}},
		{Version: Version, Type: TypeFrame, Sequence: 2, Frame: &Frame{UnixNano: 1700000000123456789, OrigLen: 8}, Payload: []byte{0, 1, 2, 0xff, 4, 5, 6, 7}},
		{Version: Version, Type: TypeHeartbeat, Sequence: 3},
		{Version: Version, Type: TypeError, Sequence: 4, Error: &Error{Code: "CAPTURE_FAILED", Message: "capture device disappeared"}},
		{Version: Version, Type: TypeClose, Sequence: 5},
	}

	for _, key := range [][]byte{nil, []byte("repeat-key")} {
		t.Run(string(key), func(t *testing.T) {
			var stream bytes.Buffer
			codec := New(&stream, &stream, key)
			for _, want := range messages {
				originalPayload := bytes.Clone(want.Payload)
				if err := codec.WriteMessage(want); err != nil {
					t.Fatalf("WriteMessage(%s): %v", want.Type, err)
				}
				if !bytes.Equal(want.Payload, originalPayload) {
					t.Fatal("WriteMessage mutated the input payload")
				}
			}
			for _, want := range messages {
				got, err := codec.ReadMessage()
				if err != nil {
					t.Fatalf("ReadMessage(%s): %v", want.Type, err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("message mismatch\n got: %#v\nwant: %#v", got, want)
				}
			}
			if _, err := codec.ReadMessage(); !errors.Is(err, io.EOF) {
				t.Fatalf("final ReadMessage error = %v, want io.EOF", err)
			}
		})
	}
}

func TestWireLayoutAndPlaintextHeader(t *testing.T) {
	msg := &Message{Version: Version, Type: TypeHeartbeat, Sequence: 7}
	var stream bytes.Buffer
	if err := New(nil, &stream, []byte("secret")).WriteMessage(msg); err != nil {
		t.Fatal(err)
	}
	wantHeader := `{"version":1,"type":"HEARTBEAT","sequence":7}`
	wire := stream.Bytes()
	if got := int(binary.BigEndian.Uint32(wire[:4])); got != len(wire) {
		t.Fatalf("total length = %d, actual = %d", got, len(wire))
	}
	if got := int(binary.BigEndian.Uint16(wire[4:6])); got != len(wantHeader) {
		t.Fatalf("header length = %d, want %d", got, len(wantHeader))
	}
	if got := string(wire[PrefixSize:]); got != wantHeader {
		t.Fatalf("header = %q, want %q", got, wantHeader)
	}
}

func TestXOROnlyObfuscatesPayloadAndKeyIsCopied(t *testing.T) {
	key := []byte("key")
	payload := []byte("captured plaintext")
	msg := &Message{
		Version: Version, Type: TypeFrame, Sequence: 1,
		Frame: &Frame{UnixNano: 123, OrigLen: int64(len(payload))}, Payload: payload,
	}
	var stream bytes.Buffer
	codec := New(nil, &stream, key)
	key[0] ^= 0xff // New must own its key copy.
	if err := codec.WriteMessage(msg); err != nil {
		t.Fatal(err)
	}
	wire := stream.Bytes()
	headerLen := int(binary.BigEndian.Uint16(wire[4:6]))
	if !bytes.Contains(wire[6:6+headerLen], []byte(`"FRAME"`)) {
		t.Fatal("JSON header was obfuscated")
	}
	gotPayload := wire[6+headerLen:]
	if bytes.Equal(gotPayload, payload) {
		t.Fatal("payload was not obfuscated")
	}
	for i := range payload {
		want := payload[i] ^ []byte("key")[i%3]
		if gotPayload[i] != want {
			t.Fatalf("payload byte %d = %#x, want %#x", i, gotPayload[i], want)
		}
	}
	got, err := New(bytes.NewReader(wire), nil, []byte("key")).ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("decoded payload = %q, want %q", got.Payload, payload)
	}
}

func TestReadRejectsNonStrictJSON(t *testing.T) {
	validHeartbeat := `{"version":1,"type":"HEARTBEAT","sequence":1}`
	tests := map[string]string{
		"not object":             `[]`,
		"null":                   `null`,
		"unknown top-level":      `{"version":1,"type":"HEARTBEAT","sequence":1,"extra":0}`,
		"case-sensitive key":     `{"Version":1,"type":"HEARTBEAT","sequence":1}`,
		"duplicate top-level":    `{"version":1,"version":1,"type":"HEARTBEAT","sequence":1}`,
		"duplicate nested":       `{"version":1,"type":"ERROR","sequence":1,"error":{"code":"X","code":"Y","message":"bad"}}`,
		"unknown nested":         `{"version":1,"type":"ERROR","sequence":1,"error":{"code":"X","message":"bad","extra":0}}`,
		"case-sensitive nested":  `{"version":1,"type":"HELLO","sequence":1,"hello":{"host":"h","iface":"i","Link_Type":1}}`,
		"two values":             validHeartbeat + `{}`,
		"trailing garbage":       validHeartbeat + `garbage`,
		"unterminated":           `{"version":1,"type":"HEARTBEAT","sequence":1`,
		"missing nested closure": `{"version":1,"type":"ERROR","sequence":1,"error":{"code":"X","message":"bad"}`,
	}
	for name, header := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := readRawMessage(t, header, nil)
			if !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("error = %v, want ErrInvalidMessage", err)
			}
		})
	}

	for _, header := range []string{" \n\t" + validHeartbeat + " \r\n"} {
		if _, err := readRawMessage(t, header, nil); err != nil {
			t.Fatalf("valid whitespace rejected: %v", err)
		}
	}
	invalidUTF8 := []byte{'{', '"', 0xff, '"', ':', '1', '}'}
	if _, err := readRawMessage(t, string(invalidUTF8), nil); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("invalid UTF-8 error = %v, want ErrInvalidMessage", err)
	}
}

func TestReadValidatesCommonFields(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   error
	}{
		{"missing version", `{"type":"HEARTBEAT","sequence":1}`, ErrInvalidMessage},
		{"null version", `{"version":null,"type":"HEARTBEAT","sequence":1}`, ErrInvalidMessage},
		{"fractional version", `{"version":1.0,"type":"HEARTBEAT","sequence":1}`, ErrInvalidMessage},
		{"string version", `{"version":"1","type":"HEARTBEAT","sequence":1}`, ErrInvalidMessage},
		{"old version", `{"version":0,"type":"HEARTBEAT","sequence":1}`, ErrUnsupportedVersion},
		{"future version", `{"version":2,"type":"HEARTBEAT","sequence":1}`, ErrUnsupportedVersion},
		{"missing type", `{"version":1,"sequence":1}`, ErrInvalidMessage},
		{"null type", `{"version":1,"type":null,"sequence":1}`, ErrInvalidMessage},
		{"unknown type", `{"version":1,"type":"UNKNOWN","sequence":1}`, ErrUnknownType},
		{"lowercase type", `{"version":1,"type":"heartbeat","sequence":1}`, ErrUnknownType},
		{"missing sequence", `{"version":1,"type":"HEARTBEAT"}`, ErrInvalidMessage},
		{"null sequence", `{"version":1,"type":"HEARTBEAT","sequence":null}`, ErrInvalidMessage},
		{"zero sequence", `{"version":1,"type":"HEARTBEAT","sequence":0}`, ErrInvalidMessage},
		{"negative sequence", `{"version":1,"type":"HEARTBEAT","sequence":-1}`, ErrInvalidMessage},
		{"fractional sequence", `{"version":1,"type":"HEARTBEAT","sequence":1.5}`, ErrInvalidMessage},
		{"overflow sequence", `{"version":1,"type":"HEARTBEAT","sequence":18446744073709551616}`, ErrInvalidMessage},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := readRawMessage(t, test.header, nil)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}

	got, err := readRawMessage(t, `{"version":1,"type":"HEARTBEAT","sequence":18446744073709551615}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sequence != ^uint64(0) {
		t.Fatalf("sequence = %d, want maximum uint64", got.Sequence)
	}
}

func TestReadValidatesHello(t *testing.T) {
	prefix := `{"version":1,"type":"HELLO","sequence":1,`
	tests := []string{
		`{"version":1,"type":"HELLO","sequence":1}`,
		prefix + `"hello":null}`,
		prefix + `"hello":{}}`,
		prefix + `"hello":{"iface":"eth0","link_type":1}}`,
		prefix + `"hello":{"host":"","iface":"eth0","link_type":1}}`,
		prefix + `"hello":{"host":"host","link_type":1}}`,
		prefix + `"hello":{"host":"host","iface":"","link_type":1}}`,
		prefix + `"hello":{"host":"host","iface":"eth0"}}`,
		prefix + `"hello":{"host":"host","iface":"eth0","link_type":null}}`,
		prefix + `"hello":{"host":"host","iface":"eth0","link_type":-1}}`,
		prefix + `"hello":{"host":"host","iface":"eth0","link_type":1.0}}`,
		prefix + `"hello":{"host":"host","iface":"eth0","link_type":4294967296}}`,
		prefix + `"hello":{"host":"host","iface":"eth0","link_type":1},"frame":null}`,
	}
	for _, header := range tests {
		if _, err := readRawMessage(t, header, nil); !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("header %s: error = %v, want ErrInvalidMessage", header, err)
		}
	}
	valid := prefix + `"hello":{"host":"host","iface":"eth0","link_type":0}}`
	if _, err := readRawMessage(t, valid, nil); err != nil {
		t.Fatalf("link type zero should be valid: %v", err)
	}
	if _, err := readRawMessage(t, valid, []byte("x")); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("HELLO payload error = %v, want ErrInvalidMessage", err)
	}
}

func TestReadValidatesFrame(t *testing.T) {
	tests := []struct {
		header  string
		payload []byte
		valid   bool
	}{
		{`{"version":1,"type":"FRAME","sequence":1}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":null}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"orig_len":0}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":null,"orig_len":0}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":1.5,"orig_len":0}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":1}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":1,"orig_len":null}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":1,"orig_len":-1}}`, nil, false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":1,"orig_len":1}}`, []byte("ab"), false},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":-1,"orig_len":2}}`, []byte("ab"), true},
		{`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":0,"orig_len":0}}`, nil, true},
	}
	for _, test := range tests {
		_, err := readRawMessage(t, test.header, test.payload)
		if test.valid && err != nil {
			t.Errorf("valid header %s rejected: %v", test.header, err)
		}
		if !test.valid && !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("header %s: error = %v, want ErrInvalidMessage", test.header, err)
		}
	}
}

func TestReadValidatesErrorHeartbeatAndClose(t *testing.T) {
	tests := []struct {
		header  string
		payload []byte
		wantErr bool
	}{
		{`{"version":1,"type":"ERROR","sequence":1}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":null}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"message":"bad"}}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"","message":"bad"}}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"BAD"}}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"BAD","message":""}}`, nil, true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"BAD","message":"bad"}}`, []byte("x"), true},
		{`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"BAD","message":"bad"}}`, nil, false},
		{`{"version":1,"type":"HEARTBEAT","sequence":1,"hello":null}`, nil, true},
		{`{"version":1,"type":"HEARTBEAT","sequence":1}`, []byte("x"), true},
		{`{"version":1,"type":"HEARTBEAT","sequence":1}`, nil, false},
		{`{"version":1,"type":"CLOSE","sequence":1,"error":null}`, nil, true},
		{`{"version":1,"type":"CLOSE","sequence":1}`, []byte("x"), true},
		{`{"version":1,"type":"CLOSE","sequence":1}`, nil, false},
	}
	for _, test := range tests {
		_, err := readRawMessage(t, test.header, test.payload)
		if test.wantErr && !errors.Is(err, ErrInvalidMessage) {
			t.Errorf("header %s: error = %v, want ErrInvalidMessage", test.header, err)
		}
		if !test.wantErr && err != nil {
			t.Errorf("valid header %s rejected: %v", test.header, err)
		}
	}
}

func TestWriteValidatesMessages(t *testing.T) {
	validHello := func() *Message {
		return &Message{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Host: "h", Iface: "i"}}
	}
	tests := []struct {
		name string
		msg  *Message
		want error
	}{
		{"nil", nil, ErrInvalidMessage},
		{"version", &Message{Type: TypeClose, Sequence: 1}, ErrUnsupportedVersion},
		{"sequence", &Message{Version: Version, Type: TypeClose}, ErrInvalidMessage},
		{"type", &Message{Version: Version, Type: "BOGUS", Sequence: 1}, ErrUnknownType},
		{"missing hello", &Message{Version: Version, Type: TypeHello, Sequence: 1}, ErrInvalidMessage},
		{"hello host", &Message{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Iface: "i"}}, ErrInvalidMessage},
		{"hello iface", &Message{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Host: "h"}}, ErrInvalidMessage},
		{"hello extra", &Message{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Host: "h", Iface: "i"}, Frame: &Frame{}}, ErrInvalidMessage},
		{"hello payload", &Message{Version: Version, Type: TypeHello, Sequence: 1, Hello: &Hello{Host: "h", Iface: "i"}, Payload: []byte("x")}, ErrInvalidMessage},
		{"missing frame", &Message{Version: Version, Type: TypeFrame, Sequence: 1}, ErrInvalidMessage},
		{"negative orig len", &Message{Version: Version, Type: TypeFrame, Sequence: 1, Frame: &Frame{OrigLen: -1}}, ErrInvalidMessage},
		{"short orig len", &Message{Version: Version, Type: TypeFrame, Sequence: 1, Frame: &Frame{OrigLen: 1}, Payload: []byte("ab")}, ErrInvalidMessage},
		{"heartbeat metadata", &Message{Version: Version, Type: TypeHeartbeat, Sequence: 1, Error: &Error{Code: "X", Message: "x"}}, ErrInvalidMessage},
		{"heartbeat payload", &Message{Version: Version, Type: TypeHeartbeat, Sequence: 1, Payload: []byte("x")}, ErrInvalidMessage},
		{"missing error", &Message{Version: Version, Type: TypeError, Sequence: 1}, ErrInvalidMessage},
		{"error code", &Message{Version: Version, Type: TypeError, Sequence: 1, Error: &Error{Message: "bad"}}, ErrInvalidMessage},
		{"error message", &Message{Version: Version, Type: TypeError, Sequence: 1, Error: &Error{Code: "BAD"}}, ErrInvalidMessage},
		{"error payload", &Message{Version: Version, Type: TypeError, Sequence: 1, Error: &Error{Code: "BAD", Message: "bad"}, Payload: []byte("x")}, ErrInvalidMessage},
		{"close metadata", &Message{Version: Version, Type: TypeClose, Sequence: 1, Hello: &Hello{Host: "h", Iface: "i"}}, ErrInvalidMessage},
		{"close payload", &Message{Version: Version, Type: TypeClose, Sequence: 1, Payload: []byte("x")}, ErrInvalidMessage},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := New(nil, io.Discard, nil).WriteMessage(test.msg)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}
	if msg := validHello(); msg.Hello.LinkType == 0 {
		if err := New(nil, io.Discard, nil).WriteMessage(msg); err != nil {
			t.Fatalf("valid zero link type rejected: %v", err)
		}
	}
}

func TestReadRejectsInvalidLengthsBeforeBodyAllocation(t *testing.T) {
	tests := []struct {
		name   string
		total  uint32
		header uint16
		want   error
	}{
		{"zero total", 0, 0, ErrInvalidLength},
		{"short total", PrefixSize - 1, 0, ErrInvalidLength},
		{"total over limit", MaxMessageSize + 1, 0, ErrLimitExceeded},
		{"zero header", PrefixSize, 0, ErrInvalidLength},
		{"header beyond empty body", PrefixSize, 1, ErrInvalidLength},
		{"header beyond body", PrefixSize + 1, 2, ErrInvalidLength},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wire := make([]byte, PrefixSize)
			binary.BigEndian.PutUint32(wire[:4], test.total)
			binary.BigEndian.PutUint16(wire[4:], test.header)
			_, err := New(bytes.NewReader(wire), nil, nil).ReadMessage()
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}

	// The complete header is enough to reject this large non-FRAME payload;
	// ReadMessage must not allocate or wait for the declared payload first.
	header := `{"version":1,"type":"HEARTBEAT","sequence":1}`
	wire := make([]byte, PrefixSize+len(header))
	binary.BigEndian.PutUint32(wire[:4], MaxMessageSize)
	binary.BigEndian.PutUint16(wire[4:6], uint16(len(header)))
	copy(wire[6:], header)
	if _, err := New(bytes.NewReader(wire), nil, nil).ReadMessage(); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("large forbidden payload error = %v, want ErrInvalidMessage", err)
	}
}

func TestWriteEnforcesHeaderAndTotalLimits(t *testing.T) {
	tooMuchMetadata := &Message{
		Version: Version, Type: TypeHello, Sequence: 1,
		Hello: &Hello{Host: strings.Repeat("x", MaxHeaderSize), Iface: "i"},
	}
	if err := New(nil, io.Discard, nil).WriteMessage(tooMuchMetadata); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversize metadata error = %v, want ErrLimitExceeded", err)
	}

	// Escaping can make an encoded header much larger than its source strings.
	escaped := &Message{
		Version: Version, Type: TypeError, Sequence: 1,
		Error: &Error{Code: "BIG", Message: strings.Repeat("\x01", MaxHeaderSize/2)},
	}
	if err := New(nil, io.Discard, nil).WriteMessage(escaped); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("escaped header error = %v, want ErrLimitExceeded", err)
	}

	payload := make([]byte, MaxPayloadSize)
	tooLargeTotal := &Message{
		Version: Version, Type: TypeFrame, Sequence: 1,
		Frame: &Frame{OrigLen: int64(len(payload))}, Payload: payload,
	}
	if err := New(nil, io.Discard, nil).WriteMessage(tooLargeTotal); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversize total error = %v, want ErrLimitExceeded", err)
	}
}

func TestReadHandlesShortReadsAndTruncation(t *testing.T) {
	msg := &Message{
		Version: Version, Type: TypeFrame, Sequence: 9,
		Frame: &Frame{UnixNano: 1234, OrigLen: 4}, Payload: []byte("data"),
	}
	wire := encodeMessage(t, msg, nil)
	got, err := New(&oneByteReader{r: bytes.NewReader(wire)}, nil, nil).ReadMessage()
	if err != nil {
		t.Fatalf("one-byte reads: %v", err)
	}
	if !reflect.DeepEqual(got, msg) {
		t.Fatalf("one-byte read message = %#v, want %#v", got, msg)
	}

	for length := 0; length < len(wire); length++ {
		_, err := New(bytes.NewReader(wire[:length]), nil, nil).ReadMessage()
		if length == 0 {
			if !errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("length 0: error = %v, want clean io.EOF", err)
			}
			continue
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("length %d: error = %v, want io.ErrUnexpectedEOF", length, err)
		}
	}
}

func TestReadDetectsNoProgressAndPreservesErrors(t *testing.T) {
	if _, err := New(zeroReader{}, nil, nil).ReadMessage(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("zero reader error = %v, want io.ErrNoProgress", err)
	}
	if _, err := New(&prefixThenZeroReader{}, nil, nil).ReadMessage(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("mid-message zero reader error = %v, want io.ErrNoProgress", err)
	}

	want := errors.New("network failed")
	if _, err := New(errorReader{err: want}, nil, nil).ReadMessage(); !errors.Is(err, want) {
		t.Fatalf("reader error = %v, want underlying error", err)
	}
	for _, reader := range []io.Reader{negativeReader{}, overReportingReader{}} {
		if _, err := New(reader, nil, nil).ReadMessage(); err == nil {
			t.Fatal("invalid reader count was accepted")
		}
	}
}

func TestWriteHandlesShortWritesAndFailures(t *testing.T) {
	msg := &Message{
		Version: Version, Type: TypeFrame, Sequence: 1,
		Frame: &Frame{UnixNano: 1, OrigLen: 10}, Payload: []byte("0123456789"),
	}
	writer := &shortWriter{max: 2}
	if err := New(nil, writer, []byte("xor")).WriteMessage(msg); err != nil {
		t.Fatalf("short writes: %v", err)
	}
	got, err := New(bytes.NewReader(writer.Bytes()), nil, []byte("xor")).ReadMessage()
	if err != nil || !reflect.DeepEqual(got, msg) {
		t.Fatalf("short-write round trip = %#v, %v", got, err)
	}

	if err := New(nil, zeroWriter{}, nil).WriteMessage(msg); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("zero writer error = %v, want io.ErrShortWrite", err)
	}
	want := errors.New("write failed")
	if err := New(nil, errorWriter{err: want}, nil).WriteMessage(msg); !errors.Is(err, want) {
		t.Fatalf("writer error = %v, want underlying error", err)
	}
	for _, writer := range []io.Writer{negativeWriter{}, overReportingWriter{}} {
		if err := New(nil, writer, nil).WriteMessage(msg); err == nil {
			t.Fatal("invalid writer count was accepted")
		}
	}
}

func TestProtocolErrorAndNilEndpoints(t *testing.T) {
	_, err := New(nil, nil, nil).ReadMessage()
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.Op != "read" {
		t.Fatalf("ReadMessage error = %#v, want read ProtocolError", err)
	}
	err = New(nil, nil, nil).WriteMessage(&Message{})
	if !errors.As(err, &protocolErr) || protocolErr.Op != "write" {
		t.Fatalf("WriteMessage error = %#v, want write ProtocolError", err)
	}
	var nilCodec *Codec
	if _, err := nilCodec.ReadMessage(); err == nil {
		t.Fatal("nil Codec.ReadMessage did not return an error")
	}
	if err := nilCodec.WriteMessage(nil); err == nil {
		t.Fatal("nil Codec.WriteMessage did not return an error")
	}
}

func readRawMessage(t *testing.T, header string, payload []byte) (*Message, error) {
	t.Helper()
	wire := make([]byte, PrefixSize+len(header)+len(payload))
	binary.BigEndian.PutUint32(wire[:4], uint32(len(wire)))
	binary.BigEndian.PutUint16(wire[4:6], uint16(len(header)))
	copy(wire[6:], header)
	copy(wire[6+len(header):], payload)
	return New(bytes.NewReader(wire), nil, nil).ReadMessage()
}

func encodeMessage(t *testing.T, msg *Message, key []byte) []byte {
	t.Helper()
	var wire bytes.Buffer
	if err := New(nil, &wire, key).WriteMessage(msg); err != nil {
		t.Fatal(err)
	}
	return wire.Bytes()
}

type oneByteReader struct{ r io.Reader }

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.r.Read(p)
}

type zeroReader struct{}

func (zeroReader) Read([]byte) (int, error) { return 0, nil }

type prefixThenZeroReader struct{ sent bool }

func (r *prefixThenZeroReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, nil
	}
	r.sent = true
	if len(p) < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	binary.BigEndian.PutUint32(p[:4], PrefixSize+1)
	return 4, nil
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

type negativeReader struct{}

func (negativeReader) Read([]byte) (int, error) { return -1, nil }

type overReportingReader struct{}

func (overReportingReader) Read(p []byte) (int, error) { return len(p) + 1, nil }

type shortWriter struct {
	bytes.Buffer
	max int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.Buffer.Write(p)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

type errorWriter struct{ err error }

func (w errorWriter) Write([]byte) (int, error) { return 0, w.err }

type negativeWriter struct{}

func (negativeWriter) Write([]byte) (int, error) { return -1, nil }

type overReportingWriter struct{}

func (overReportingWriter) Write(p []byte) (int, error) { return len(p) + 1, nil }
