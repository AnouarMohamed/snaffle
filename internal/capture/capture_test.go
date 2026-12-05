package capture

import (
	"errors"
	"net"
	"testing"

	"github.com/gopacket/gopacket/pcap"
)

func TestChooseInterface(t *testing.T) {
	devices := []pcap.Interface{
		{Name: "any", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("10.0.0.1")}}},
		{Name: "lo", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("127.0.0.1")}}},
		{Name: "ip6", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("2001:db8::1")}}},
		{Name: "eth0", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.168.56.10")}}},
	}
	got, err := ChooseInterface(devices)
	if err != nil {
		t.Fatal(err)
	}
	if got != "eth0" {
		t.Fatalf("ChooseInterface() = %q, want eth0", got)
	}
}

func TestChooseInterfaceNone(t *testing.T) {
	if _, err := ChooseInterface([]pcap.Interface{{Name: "any"}, {Name: "lo"}}); err == nil {
		t.Fatal("ChooseInterface accepted no physical interface")
	}
}

func TestExcludeCollector(t *testing.T) {
	lookup := func(host string) ([]net.IP, error) {
		if host != "collector.test" {
			t.Fatalf("lookup host = %q", host)
		}
		return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, nil
	}
	got, err := ExcludeCollector("tcp port 80", "collector.test:4444", lookup)
	if err != nil {
		t.Fatal(err)
	}
	want := "(tcp port 80) and (not host 192.0.2.10 and not host 2001:db8::10)"
	if got != want {
		t.Fatalf("ExcludeCollector() = %q, want %q", got, want)
	}
}

func TestExcludeCollectorErrors(t *testing.T) {
	lookupErr := errors.New("not found")
	if _, err := ExcludeCollector("", "bad-address", net.LookupIP); err == nil {
		t.Fatal("accepted malformed collector address")
	}
	_, err := ExcludeCollector("", "collector.test:4444", func(string) ([]net.IP, error) {
		return nil, lookupErr
	})
	if !errors.Is(err, lookupErr) {
		t.Fatalf("error = %v, want lookup error", err)
	}
}

func TestExcludeCollectorNoCollector(t *testing.T) {
	called := false
	got, err := ExcludeCollector("udp", "", func(string) ([]net.IP, error) {
		called = true
		return nil, nil
	})
	if err != nil || got != "udp" || called {
		t.Fatalf("got %q, %v, lookup called %v", got, err, called)
	}
}

func TestExcludeCollectorDeduplicates(t *testing.T) {
	got, err := ExcludeCollector("", "host:1", func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.1")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "(not host 192.0.2.1)" {
		t.Fatalf("filter = %q", got)
	}
}
