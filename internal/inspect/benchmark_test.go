package inspect

import (
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func BenchmarkInspectHTTPFrame(b *testing.B) {
	request := []byte("POST /login HTTP/1.1\r\nHost: benchmark.test\r\nContent-Length: 16\r\n\r\npassword=hunter2")
	frame := tcpFrame(b, false, "10.0.0.1", "10.0.0.2", 12345, 80, 1, false, request)
	b.ReportAllocs()
	b.SetBytes(int64(len(frame)))
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		inspector := New(Options{})
		if events := inspector.Inspect(frame, layers.LinkTypeEthernet, testNow); len(events) == 0 {
			b.Fatal("no events")
		}
	}
}

func BenchmarkInspectOutOfOrderHTTP(b *testing.B) {
	request := []byte("GET /benchmark HTTP/1.1\r\nHost: benchmark.test\r\nUser-Agent: snaffle-benchmark\r\n\r\n")
	firstLen, secondLen := 7, 31
	first := tcpFrame(b, false, "10.0.0.1", "10.0.0.2", 12345, 80, 1001, false, request[:firstLen])
	second := tcpFrame(b, false, "10.0.0.1", "10.0.0.2", 12345, 80, uint32(1001+firstLen), false, request[firstLen:firstLen+secondLen])
	third := tcpFrame(b, false, "10.0.0.1", "10.0.0.2", 12345, 80, uint32(1001+firstLen+secondLen), false, request[firstLen+secondLen:])
	b.ReportAllocs()
	b.SetBytes(int64(len(first) + len(second) + len(third)))
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		inspector := New(Options{})
		inspector.Inspect(third, layers.LinkTypeEthernet, testNow)
		inspector.Inspect(second, layers.LinkTypeEthernet, testNow)
		if events := inspector.Inspect(first, layers.LinkTypeEthernet, testNow); len(events) == 0 {
			b.Fatal("no events")
		}
	}
}
