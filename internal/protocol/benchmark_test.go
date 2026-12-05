package protocol

import (
	"bytes"
	"testing"
)

func BenchmarkFrameRoundTrip(b *testing.B) {
	payload := make([]byte, 1500)
	for index := range payload {
		payload[index] = byte(index)
	}
	message := &Message{Version: Version, Type: TypeFrame, Sequence: 1,
		Frame: &Frame{UnixNano: 1700000000000000000, OrigLen: int64(len(payload))}, Payload: payload}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		var wire bytes.Buffer
		if err := New(nil, &wire, nil).WriteMessage(message); err != nil {
			b.Fatal(err)
		}
		decoded, err := New(&wire, nil, nil).ReadMessage()
		if err != nil {
			b.Fatal(err)
		}
		if len(decoded.Payload) != len(payload) {
			b.Fatal("payload length changed")
		}
	}
}

func BenchmarkFrameRoundTripXOR(b *testing.B) {
	payload := make([]byte, 1500)
	message := &Message{Version: Version, Type: TypeFrame, Sequence: 1,
		Frame: &Frame{UnixNano: 1700000000000000000, OrigLen: int64(len(payload))}, Payload: payload}
	key := []byte("benchmark-key")
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		var wire bytes.Buffer
		if err := New(nil, &wire, key).WriteMessage(message); err != nil {
			b.Fatal(err)
		}
		if _, err := New(&wire, nil, key).ReadMessage(); err != nil {
			b.Fatal(err)
		}
	}
}
