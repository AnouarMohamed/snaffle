package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestNewCaptureInfo(t *testing.T) {
	ts := time.Unix(123, 456)
	tests := []struct {
		name     string
		captured int
		original int64
		want     int
	}{
		{name: "preserves larger wire length", captured: 60, original: 1500, want: 1500},
		{name: "equal lengths", captured: 60, original: 60, want: 60},
		{name: "rejects smaller wire length", captured: 60, original: 59, want: 60},
		{name: "rejects missing wire length", captured: 60, original: 0, want: 60},
		{name: "rejects negative wire length", captured: 60, original: -1, want: 60},
		{name: "rejects pcap overflow", captured: 60, original: int64(^uint32(0)) + 1, want: 60},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ci := newCaptureInfo(ts, test.captured, test.original)
			if ci.Timestamp != ts || ci.CaptureLength != test.captured || ci.Length != test.want {
				t.Fatalf("newCaptureInfo() = %+v, want timestamp %v, captured %d, original %d", ci, ts, test.captured, test.want)
			}
		})
	}
}

func TestCaptureInfoRoundTripPreservesOriginalLength(t *testing.T) {
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(96, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 60)
	want := newCaptureInfo(time.Unix(123, 456), len(payload), 1500)
	if err := w.WritePacket(want, payload); err != nil {
		t.Fatal(err)
	}

	r, err := pcapgo.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	gotPayload, got, err := r.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotPayload) != 60 || got.CaptureLength != 60 || got.Length != 1500 {
		t.Fatalf("round trip = payload %d, capture info %+v", len(gotPayload), got)
	}
}

func TestChooseIfaceRejectsPseudoAndLoopbackDevices(t *testing.T) {
	devs := []pcap.Interface{
		{Name: "any", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("10.0.0.1")}}},
		{Name: "lo", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("127.0.0.1")}}},
		{Name: "v4only", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("::1")}}},
		{Name: "unset", Addresses: []pcap.InterfaceAddress{{IP: net.IPv4zero}}},
		{Name: "eth0", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.56.10")}}},
	}
	got, err := chooseIface(devs)
	if err != nil {
		t.Fatalf("chooseIface() error = %v", err)
	}
	if got != "eth0" {
		t.Fatalf("chooseIface() = %q, want eth0", got)
	}
}

func TestChooseIfaceReportsNoUsableDevice(t *testing.T) {
	if _, err := chooseIface([]pcap.Interface{{Name: "any"}, {Name: "lo"}}); err == nil {
		t.Fatal("chooseIface() accepted only pseudo/loopback devices")
	}
}

func TestCreateCaptureFileNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	requested := filepath.Join(dir, "capture.pcap")
	now := time.Unix(1_700_000_000, 123)

	first, firstPath, err := createCaptureFile(requested, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.WriteString("original"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, secondPath, err := createCaptureFile(requested, now)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	third, thirdPath, err := createCaptureFile(requested, now)
	if err != nil {
		t.Fatal(err)
	}
	third.Close()

	if firstPath != requested || secondPath == firstPath || thirdPath == firstPath || thirdPath == secondPath {
		t.Fatalf("unexpected capture paths: %q, %q, %q", firstPath, secondPath, thirdPath)
	}
	contents, err := os.ReadFile(requested)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "original" {
		t.Fatalf("original capture was changed to %q", contents)
	}
}

func TestCreateCollectorFileAvoidsSameTimestampCollision(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 123)
	first, firstPath, err := createCollectorFile(dir, "host", "192.0.2.1:1234", now)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	second, secondPath, err := createCollectorFile(dir, "host", "192.0.2.1:1234", now)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	if firstPath == secondPath {
		t.Fatalf("collector reused path %q", firstPath)
	}
}
