package protocol

import (
	"bytes"
	"encoding/binary"
	"io"
	"reflect"
	"testing"
)

func FuzzReadMessage(f *testing.F) {
	seedHeaders := []string{
		`{"version":1,"type":"HELLO","sequence":1,"hello":{"host":"h","iface":"i","link_type":1}}`,
		`{"version":1,"type":"FRAME","sequence":2,"frame":{"unix_nano":123,"orig_len":4}}`,
		`{"version":1,"type":"HEARTBEAT","sequence":3}`,
		`{"version":1,"type":"ERROR","sequence":4,"error":{"code":"BAD","message":"bad"}}`,
		`{"version":1,"type":"CLOSE","sequence":5}`,
	}
	for _, header := range seedHeaders {
		payload := []byte(nil)
		if header == seedHeaders[1] {
			payload = []byte("data")
		}
		f.Add(fuzzWire(header, payload))
	}
	f.Add([]byte{0, 0, 0, 5, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte("not a wire message"))

	f.Fuzz(func(t *testing.T, wire []byte) {
		codec := New(bytes.NewReader(wire), nil, []byte("fuzz-key"))
		msg, err := codec.ReadMessage()
		if err != nil {
			return
		}
		if msg == nil {
			t.Fatal("ReadMessage returned a nil message without an error")
		}

		// Every accepted message must also pass the writer's independent
		// validation and survive another decode without changing meaning.
		var reencoded bytes.Buffer
		if err := New(nil, &reencoded, []byte("fuzz-key")).WriteMessage(msg); err != nil {
			t.Fatalf("accepted message cannot be re-encoded: %v\nmessage: %#v", err, msg)
		}
		got, err := New(bytes.NewReader(reencoded.Bytes()), nil, []byte("fuzz-key")).ReadMessage()
		if err != nil {
			t.Fatalf("re-encoded message cannot be decoded: %v", err)
		}
		if !reflect.DeepEqual(got, msg) {
			t.Fatalf("round trip changed message\n got: %#v\nwant: %#v", got, msg)
		}
	})
}

func FuzzDecodeHeader(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"version":1,"type":"HEARTBEAT","sequence":1}`),
		[]byte(`{"version":1,"type":"FRAME","sequence":1,"frame":{"unix_nano":0,"orig_len":0}}`),
		[]byte(`{"version":1,"type":"ERROR","sequence":1,"error":{"code":"X","message":"x"}}`),
		[]byte(`{"version":1,"type":"BOGUS","sequence":1}`),
		[]byte(`{}`), []byte(`null`), []byte{0, 0xff, '{', '}'},
	} {
		f.Add(seed, uint16(0))
	}
	f.Fuzz(func(t *testing.T, header []byte, payloadLen uint16) {
		msg, err := decodeHeader(header, int64(payloadLen))
		if err != nil {
			return
		}
		if msg == nil {
			t.Fatal("decodeHeader returned a nil message without an error")
		}
		msg.Payload = make([]byte, int(payloadLen))
		if err := New(nil, io.Discard, nil).WriteMessage(msg); err != nil {
			t.Fatalf("accepted header cannot be encoded: %v\nmessage: %#v", err, msg)
		}
	})
}

func fuzzWire(header string, payload []byte) []byte {
	wire := make([]byte, PrefixSize+len(header)+len(payload))
	binary.BigEndian.PutUint32(wire[:4], uint32(len(wire)))
	binary.BigEndian.PutUint16(wire[4:6], uint16(len(header)))
	copy(wire[PrefixSize:], header)
	copy(wire[PrefixSize+len(header):], payload)
	return wire
}
