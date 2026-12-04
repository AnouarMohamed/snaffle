package main

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

type fakePacketWriter struct {
	packets [][]byte
	err     error
}

func (w *fakePacketWriter) WritePacketData(data []byte) error {
	if w.err != nil {
		return w.err
	}
	w.packets = append(w.packets, append([]byte(nil), data...))
	return nil
}

func testMAC(last byte) net.HardwareAddr {
	return net.HardwareAddr{0x02, 0, 0, 0, 0, last}
}

func TestSendARP(t *testing.T) {
	w := &fakePacketWriter{}
	err := sendARP(w, testMAC(1), testMAC(2), net.ParseIP("192.168.56.1"), testMAC(1), net.ParseIP("192.168.56.2"), testMAC(2), layers.ARPRequest)
	if err != nil {
		t.Fatalf("sendARP() error = %v", err)
	}
	// gopacket pads the 42-byte Ethernet/ARP payload to Ethernet's 60-byte
	// minimum frame size (excluding the interface-generated FCS).
	if len(w.packets) != 1 || len(w.packets[0]) != 60 {
		t.Fatalf("sendARP() packets = %d, first length = %d; want one 60-byte packet", len(w.packets), len(w.packets[0]))
	}
}

func TestSendARPSurfacesWriteError(t *testing.T) {
	want := errors.New("transmit failed")
	w := &fakePacketWriter{err: want}
	err := sendARP(w, testMAC(1), testMAC(2), net.ParseIP("192.168.56.1"), testMAC(1), net.ParseIP("192.168.56.2"), testMAC(2), layers.ARPReply)
	if !errors.Is(err, want) {
		t.Fatalf("sendARP() error = %v, want %v", err, want)
	}
}

func TestSendARPRejectsInvalidAddresses(t *testing.T) {
	tests := []struct {
		name      string
		senderIP  net.IP
		targetMAC net.HardwareAddr
	}{
		{name: "non-IPv4 sender", senderIP: net.ParseIP("::1"), targetMAC: testMAC(2)},
		{name: "short target MAC", senderIP: net.ParseIP("192.168.56.1"), targetMAC: net.HardwareAddr{1, 2}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			w := &fakePacketWriter{}
			err := sendARP(w, testMAC(1), testMAC(2), test.senderIP, testMAC(1), net.ParseIP("192.168.56.2"), test.targetMAC, layers.ARPReply)
			if err == nil {
				t.Fatal("sendARP() accepted invalid addresses")
			}
			if len(w.packets) != 0 {
				t.Fatal("sendARP() transmitted an invalid packet")
			}
		})
	}
}

func TestValidateARPInterval(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		if err := validateARPInterval(interval); err == nil {
			t.Fatalf("validateARPInterval(%s) accepted invalid interval", interval)
		}
	}
	if err := validateARPInterval(time.Millisecond); err != nil {
		t.Fatalf("validateARPInterval() error = %v", err)
	}
}
