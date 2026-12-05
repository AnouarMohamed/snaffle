package arp

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

type fakeWriter struct {
	packets [][]byte
	err     error
}

func (w *fakeWriter) WritePacketData(data []byte) error {
	if w.err != nil {
		return w.err
	}
	w.packets = append(w.packets, append([]byte(nil), data...))
	return nil
}

func mac(last byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, last} }

func validARPCall(writer PacketWriter) error {
	return SendARP(writer, mac(1), mac(2), net.ParseIP("192.168.56.1"), mac(1), net.ParseIP("192.168.56.2"), mac(2), layers.ARPReply)
}

func TestSendARP(t *testing.T) {
	writer := &fakeWriter{}
	if err := validARPCall(writer); err != nil {
		t.Fatal(err)
	}
	if len(writer.packets) != 1 || len(writer.packets[0]) != 60 {
		t.Fatalf("packets = %d, length = %d; want one padded 60-byte frame", len(writer.packets), len(writer.packets[0]))
	}
}

func TestSendARPErrors(t *testing.T) {
	want := errors.New("transmit failed")
	if err := validARPCall(&fakeWriter{err: want}); !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if err := validARPCall(nil); err == nil {
		t.Fatal("accepted nil writer")
	}
	writer := &fakeWriter{}
	if err := SendARP(writer, mac(1), mac(2), net.ParseIP("::1"), mac(1), net.ParseIP("192.168.56.2"), mac(2), layers.ARPReply); err == nil {
		t.Fatal("accepted IPv6 ARP protocol address")
	}
	if err := SendARP(writer, mac(1), mac(2), net.ParseIP("192.168.56.1"), mac(1), net.ParseIP("192.168.56.2"), net.HardwareAddr{1}, layers.ARPReply); err == nil {
		t.Fatal("accepted short MAC")
	}
	if err := SendARP(writer, mac(1), mac(2), net.ParseIP("192.168.56.1"), mac(1), net.ParseIP("192.168.56.2"), mac(2), 99); err == nil {
		t.Fatal("accepted invalid operation")
	}
	if len(writer.packets) != 0 {
		t.Fatal("invalid calls transmitted packets")
	}
}

func TestValidateConfig(t *testing.T) {
	valid := Config{Victim: net.ParseIP("192.168.56.20"), Gateway: net.ParseIP("192.168.56.30"), Interval: time.Second}
	if err := ValidateConfig(valid); err != nil {
		t.Fatal(err)
	}
	tests := []Config{
		{Victim: valid.Victim, Gateway: valid.Gateway, Interval: -time.Second},
		{Victim: net.ParseIP("::1"), Gateway: valid.Gateway},
		{Victim: net.ParseIP("0.0.0.0"), Gateway: valid.Gateway},
		{Victim: valid.Victim, Gateway: valid.Victim},
		{Victim: valid.Victim, Gateway: valid.Gateway, RestoreAttempts: -1},
	}
	for i, config := range tests {
		if err := ValidateConfig(config); err == nil {
			t.Errorf("invalid config %d was accepted", i)
		}
	}
}

// addressForTargets normally receives *net.IPNet values, which also implement
// net.Addr. Use those directly to exercise subnet selection.
func TestAddressForTargets(t *testing.T) {
	_, local, err := net.ParseCIDR("192.168.56.10/24")
	if err != nil {
		t.Fatal(err)
	}
	local.IP = net.ParseIP("192.168.56.10")
	addresses := []net.Addr{local}
	got, err := addressForTargets("eth0", addresses, net.ParseIP("192.168.56.20"), net.ParseIP("192.168.56.30"))
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "192.168.56.10" {
		t.Fatalf("local address = %s", got)
	}
	if _, err := addressForTargets("eth0", addresses, net.ParseIP("10.0.0.20"), net.ParseIP("192.168.56.30")); err == nil {
		t.Fatal("accepted target on another subnet")
	}
}

func TestRestoreAttemptsBothHostsAndReportsErrors(t *testing.T) {
	config := Config{
		Victim: net.ParseIP("192.168.56.20"), Gateway: net.ParseIP("192.168.56.30"),
		RestoreAttempts: 3, RestoreInterval: time.Nanosecond,
	}
	writer := &fakeWriter{}
	if err := restore(writer, config, mac(1), mac(2), mac(3)); err != nil {
		t.Fatal(err)
	}
	if len(writer.packets) != 6 {
		t.Fatalf("restoration sent %d packets, want 6", len(writer.packets))
	}
	writer.err = errors.New("send failed")
	if err := restore(writer, config, mac(1), mac(2), mac(3)); err == nil {
		t.Fatal("restoration hid send failures")
	}
}
