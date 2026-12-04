package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"testing"
)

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

type errorWriter struct {
	err error
}

func (w errorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteMsgHandlesShortWrites(t *testing.T) {
	oldKey := xorKey
	xorKey = []byte("test-key")
	t.Cleanup(func() { xorKey = oldKey })

	w := &shortWriter{max: 3}
	header := []byte(`{"kind":"frame"}`)
	payload := []byte("payload that needs several writes")
	if err := writeMsg(w, header, payload); err != nil {
		t.Fatalf("writeMsg() error = %v", err)
	}

	gotHeader, gotPayload, err := readMsg(bufio.NewReader(bytes.NewReader(w.Bytes())))
	if err != nil {
		t.Fatalf("readMsg() error = %v", err)
	}
	if !bytes.Equal(gotHeader, header) {
		t.Fatalf("header = %q, want %q", gotHeader, header)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload = %q, want %q", gotPayload, payload)
	}
}

func TestWriteAllDetectsNoProgress(t *testing.T) {
	if err := writeAll(zeroWriter{}, []byte("data")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeAll() error = %v, want io.ErrShortWrite", err)
	}
}

func TestWriteMsgSurfacesWriterError(t *testing.T) {
	want := errors.New("connection failed")
	err := writeMsg(errorWriter{err: want}, []byte(`{}`), []byte("frame"))
	if !errors.Is(err, want) {
		t.Fatalf("writeMsg() error = %v, want %v", err, want)
	}
}

func TestWriteMsgRejectsInvalidSizes(t *testing.T) {
	if err := writeMsg(io.Discard, make([]byte, 65536), nil); err == nil {
		t.Fatal("writeMsg() accepted a header larger than uint16")
	}
	if err := writeMsg(io.Discard, nil, make([]byte, maxMsg)); err == nil {
		t.Fatal("writeMsg() accepted a message larger than maxMsg")
	}
}

func TestReadMsgRejectsTruncatedMessage(t *testing.T) {
	var wire bytes.Buffer
	if err := writeMsg(&wire, []byte(`{}`), []byte("payload")); err != nil {
		t.Fatal(err)
	}
	truncated := wire.Bytes()[:wire.Len()-1]
	_, _, err := readMsg(bufio.NewReader(bytes.NewReader(truncated)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("readMsg() error = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestReadMsgRejectsInvalidLengths(t *testing.T) {
	tests := map[string][]byte{
		"total too small":    {0, 0, 0, 5, 0, 0},
		"total too large":    {0xff, 0xff, 0xff, 0xff, 0, 0},
		"header beyond body": {0, 0, 0, 6, 0, 1},
	}
	for name, wire := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := readMsg(bufio.NewReader(bytes.NewReader(wire))); err == nil {
				t.Fatal("readMsg() accepted invalid lengths")
			}
		})
	}
}
