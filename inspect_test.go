package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func appendUint16(dst []byte, value int) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(value))
	return append(dst, b[:]...)
}

func testClientHello(name string) []byte {
	serverName := []byte{0}
	serverName = appendUint16(serverName, len(name))
	serverName = append(serverName, name...)
	extensionData := appendUint16(nil, len(serverName))
	extensionData = append(extensionData, serverName...)

	extensions := []byte{0, 0}
	extensions = appendUint16(extensions, len(extensionData))
	extensions = append(extensions, extensionData...)

	hello := []byte{0x03, 0x03}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 3, 1, 2, 3) // session ID
	hello = appendUint16(hello, 4)
	hello = append(hello, 0x13, 0x01, 0x13, 0x02)
	hello = append(hello, 1, 0) // one null compression method
	hello = appendUint16(hello, len(extensions))
	hello = append(hello, extensions...)

	record := []byte{1, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}
	record = append(record, hello...)
	wire := []byte{0x16, 0x03, 0x03}
	wire = appendUint16(wire, len(record))
	return append(wire, record...)
}

func TestExtractSNI(t *testing.T) {
	wire := testClientHello("example.com")
	if got := extractSNI(wire); got != "example.com" {
		t.Fatalf("extractSNI() = %q, want example.com", got)
	}
}

func TestExtractSNIRejectsEveryTruncatedPrefix(t *testing.T) {
	wire := testClientHello("example.com")
	for length := 0; length < len(wire); length++ {
		if got := extractSNI(wire[:length]); got != "" {
			t.Fatalf("extractSNI(prefix of %d bytes) = %q, want empty", length, got)
		}
	}
}

func TestExtractSNIRejectsMalformedLengths(t *testing.T) {
	t.Run("record", func(t *testing.T) {
		wire := testClientHello("example.com")
		wire[3], wire[4] = 0xff, 0xff
		if got := extractSNI(wire); got != "" {
			t.Fatalf("extractSNI() = %q, want empty", got)
		}
	})
	t.Run("handshake", func(t *testing.T) {
		wire := testClientHello("example.com")
		wire[6], wire[7], wire[8] = 0xff, 0xff, 0xff
		if got := extractSNI(wire); got != "" {
			t.Fatalf("extractSNI() = %q, want empty", got)
		}
	})
	t.Run("session ID", func(t *testing.T) {
		wire := testClientHello("example.com")
		wire[43] = 0xff
		if got := extractSNI(wire); got != "" {
			t.Fatalf("extractSNI() = %q, want empty", got)
		}
	})
	t.Run("server name", func(t *testing.T) {
		wire := testClientHello("example.com")
		index := bytes.Index(wire, []byte("example.com"))
		if index < 3 {
			t.Fatal("test ClientHello does not contain SNI")
		}
		wire[index-2], wire[index-1] = 0xff, 0xff
		if got := extractSNI(wire); got != "" {
			t.Fatalf("extractSNI() = %q, want empty", got)
		}
	})
}

func FuzzExtractSNI(f *testing.F) {
	f.Add(testClientHello("example.com"))
	f.Add([]byte{0x16, 0x03, 0x03, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = extractSNI(data)
	})
}

func testDNSMessage(t *testing.T) []byte {
	t.Helper()
	dns := &layers.DNS{
		ID: 0x1234,
		QR: true,
		RD: true,
		Questions: []layers.DNSQuestion{
			{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN},
			{Name: []byte("lab.test"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN},
		},
	}
	buf := gopacket.NewSerializeBuffer()
	if err := dns.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatalf("serialize DNS: %v", err)
	}
	return buf.Bytes()
}

func TestDNSQuestionNames(t *testing.T) {
	message := testDNSMessage(t)
	want := []string{"example.com", "lab.test"}

	t.Run("UDP", func(t *testing.T) {
		got, err := dnsQuestionNames(message, false)
		if err != nil {
			t.Fatalf("dnsQuestionNames() error = %v", err)
		}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("dnsQuestionNames() = %q, want %q", got, want)
		}
	})
	t.Run("TCP", func(t *testing.T) {
		wire := appendUint16(nil, len(message))
		wire = append(wire, message...)
		got, err := dnsQuestionNames(wire, true)
		if err != nil {
			t.Fatalf("dnsQuestionNames() error = %v", err)
		}
		if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("dnsQuestionNames() = %q, want %q", got, want)
		}
	})
}

func TestDNSQuestionNamesRejectsMalformedInput(t *testing.T) {
	message := testDNSMessage(t)
	truncatedTCP := appendUint16(nil, len(message)+10)
	truncatedTCP = append(truncatedTCP, message...)
	for name, test := range map[string]struct {
		data []byte
		tcp  bool
	}{
		"empty UDP":        {nil, false},
		"short UDP":        {[]byte{1, 2, 3}, false},
		"missing TCP size": {[]byte{0}, true},
		"zero TCP size":    {[]byte{0, 0}, true},
		"truncated TCP":    {truncatedTCP, true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := dnsQuestionNames(test.data, test.tcp); err == nil {
				t.Fatal("dnsQuestionNames() accepted malformed input")
			}
		})
	}
}
