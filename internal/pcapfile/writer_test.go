package pcapfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestNewCaptureInfo(t *testing.T) {
	ts := time.Unix(123, 456)
	tests := []struct {
		captured int
		original int64
		want     int
	}{
		{60, 1500, 1500},
		{60, 60, 60},
		{60, 59, 60},
		{60, 0, 60},
		{60, -1, 60},
		{60, int64(^uint32(0)) + 1, 60},
	}
	for _, test := range tests {
		ci := NewCaptureInfo(ts, test.captured, test.original)
		if ci.Timestamp != ts || ci.CaptureLength != test.captured || ci.Length != test.want {
			t.Errorf("NewCaptureInfo(%d, %d) = %+v, want original %d", test.captured, test.original, ci, test.want)
		}
	}
}

func TestPCAPRoundTripPreservesLengths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	writer, err := CreateLocal(path, 96, layers.LinkTypeEthernet, 1024)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 60)
	wantTime := time.Unix(123, 456)
	if err := writer.WritePacket(NewCaptureInfo(wantTime, len(payload), 1500), payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	gotPayload, ci, err := reader.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotPayload) != 60 || ci.CaptureLength != 60 || ci.Length != 1500 || !ci.Timestamp.Equal(wantTime) {
		t.Fatalf("round trip = %d bytes, %+v", len(gotPayload), ci)
	}
}

func TestCreateLocalNeverOverwrites(t *testing.T) {
	requested := filepath.Join(t.TempDir(), "capture.pcap")
	now := time.Unix(1_700_000_000, 123)
	first, err := createLocalAt(requested, now, 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	original, err := os.ReadFile(requested)
	if err != nil {
		t.Fatal(err)
	}
	second, err := createLocalAt(requested, now, 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	third, err := createLocalAt(requested, now, 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	third.Close()
	if second.Path() == requested || third.Path() == requested || second.Path() == third.Path() {
		t.Fatalf("non-unique paths: %q, %q, %q", requested, second.Path(), third.Path())
	}
	after, err := os.ReadFile(requested)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("original PCAP was modified")
	}
}

func TestCollectorNamesDoNotCollide(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 123)
	first, err := createCollectorAt(dir, "host", "192.0.2.1:1234", now, 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	second, err := createCollectorAt(dir, "host", "192.0.2.1:1234", now, 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	if first.Path() == second.Path() {
		t.Fatalf("reused collector path %q", first.Path())
	}
}

func TestCaptureSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limited.pcap")
	writer, err := CreateLocal(path, 65535, layers.LinkTypeEthernet, 24+16+4)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := writer.WritePacket(NewCaptureInfo(time.Now(), 4, 4), make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	err = writer.WritePacket(NewCaptureInfo(time.Now(), 1, 1), make([]byte, 1))
	if !errors.Is(err, ErrCaptureLimit) {
		t.Fatalf("second write error = %v, want ErrCaptureLimit", err)
	}
}

func TestWriterRejectsUnrepresentableTimestamp(t *testing.T) {
	writer, err := CreateLocal(filepath.Join(t.TempDir(), "capture.pcap"), 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	ci := NewCaptureInfo(time.Unix(-1, 0), 1, 1)
	if err := writer.WritePacket(ci, []byte{0}); err == nil {
		t.Fatal("accepted negative PCAP timestamp")
	}
}

func TestWriterCloseIsIdempotent(t *testing.T) {
	writer, err := CreateLocal(filepath.Join(t.TempDir(), "capture.pcap"), 65535, layers.LinkTypeEthernet, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writer.WritePacket(NewCaptureInfo(time.Now(), 1, 1), []byte{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close error = %v", err)
	}
}
