package inspect

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var testNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func tcpFrame(t testing.TB, ipv6 bool, srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, syn bool, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort),
		Seq: seq, SYN: syn, ACK: !syn, Window: 65535,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if ipv6 {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP), NextHeader: layers.IPProtocolTCP}
		if err = tcp.SetNetworkLayerForChecksum(ip); err == nil {
			err = gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload))
		}
	} else {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP), Protocol: layers.IPProtocolTCP}
		if err = tcp.SetNetworkLayerForChecksum(ip); err == nil {
			err = gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload))
		}
	}
	if err != nil {
		t.Fatalf("serialize TCP: %v", err)
	}
	return buf.Bytes()
}

func udpFrame(t *testing.T, ipv6 bool, srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if ipv6 {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP), NextHeader: layers.IPProtocolUDP}
		if err = udp.SetNetworkLayerForChecksum(ip); err == nil {
			err = gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload))
		}
	} else {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP), Protocol: layers.IPProtocolUDP}
		if err = udp.SetNetworkLayerForChecksum(ip); err == nil {
			err = gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload))
		}
	}
	if err != nil {
		t.Fatalf("serialize UDP: %v", err)
	}
	return buf.Bytes()
}

func dnsMessage(t *testing.T, response bool, names ...string) []byte {
	t.Helper()
	d := &layers.DNS{ID: 0x1234, QR: response, OpCode: layers.DNSOpCodeQuery, RD: true}
	for _, name := range names {
		d.Questions = append(d.Questions, layers.DNSQuestion{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN})
	}
	if response && len(names) > 0 {
		d.AA = true
		d.Answers = []layers.DNSResourceRecord{{Name: []byte(names[0]), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30, IP: net.ParseIP("192.0.2.1")}}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, d); err != nil {
		t.Fatalf("serialize DNS: %v", err)
	}
	return buf.Bytes()
}

func inspectOne(i *Inspector, frame []byte) []Event {
	return i.Inspect(frame, layers.LinkTypeEthernet, testNow)
}

func messages(events []Event) string {
	var b strings.Builder
	for _, event := range events {
		fmt.Fprintf(&b, "%s:%s heuristic=%v\n", event.Protocol, event.Message, event.Heuristic)
	}
	return b.String()
}

func TestHTTPSplitOutOfOrderRetransmissionAndOverlap(t *testing.T) {
	i := New(Options{})
	const src, dst = "10.0.0.1", "10.0.0.2"
	if events := inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, 1000, true, nil)); len(events) != 0 {
		t.Fatalf("SYN events: %v", events)
	}
	body := "user=admin&password=hunter2\n"
	request := []byte(fmt.Sprintf("POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
	first, second, third := request[:4], request[4:57], request[57:]
	secondSeq := uint32(1001 + len(first))
	thirdSeq := secondSeq + uint32(len(second))

	if events := inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, thirdSeq, false, third)); len(events) != 0 {
		t.Fatalf("future segment produced misleading events: %v", events)
	}
	if events := inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, secondSeq, false, second)); len(events) != 0 {
		t.Fatalf("gapped segment produced events: %v", events)
	}
	// Exact and partial retransmissions must not consume additional memory or
	// produce duplicates once the gap is filled.
	inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, thirdSeq, false, third))
	events := inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, 1001, false, first))
	text := messages(events)
	for _, wanted := range []string{"POST /login HTTP/1.1", "Host: example.test", "Body: user=admin&password=hunter2", "heuristic", "heuristic=true"} {
		if !strings.Contains(text, wanted) {
			t.Errorf("events missing %q:\n%s", wanted, text)
		}
	}
	for _, event := range events {
		if strings.Contains(strings.ToLower(event.Message), "password") && (!event.Heuristic || !strings.Contains(event.Message, "heuristic")) {
			t.Errorf("credential event not labelled heuristic: %+v", event)
		}
	}
	before := len(events)
	events = inspectOne(i, tcpFrame(t, false, src, dst, 12345, 80, 1001, false, request[:20]))
	if len(events) != 0 {
		t.Fatalf("overlap replay produced duplicates: %v", events)
	}
	if before == 0 {
		t.Fatal("no HTTP events")
	}
}

func TestHTTPSessionCredentialEvents(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		port    uint16
		want    string
	}{
		{name: "cookie", port: 80, payload: "GET /account HTTP/1.1\r\nCookie: session=abc123\r\n\r\n", want: "Cookie: session=abc123"},
		{name: "authorization", port: 80, payload: "GET /api HTTP/1.1\r\nAuthorization: Bearer abc123\r\n\r\n", want: "Authorization: Bearer abc123"},
		{name: "set cookie", port: 80, payload: "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; HttpOnly\r\nContent-Length: 0\r\n\r\n", want: "Set-Cookie: session=abc123; HttpOnly"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			frame := tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, test.port, 1, false, []byte(test.payload))
			events := inspectOne(New(Options{}), frame)
			found := false
			for _, event := range events {
				if event.Protocol == "session" && event.Heuristic && strings.Contains(event.Message, test.want) {
					found = true
				}
			}
			if !found {
				t.Fatalf("session event %q missing from %+v", test.want, events)
			}
		})
	}
}

func TestHandshakelessFlowWaitsForRecognizableStart(t *testing.T) {
	i := New(Options{})
	// The first observed bytes do not establish an HTTP boundary. They must not
	// be emitted or cause a later request to be discarded as a retransmission.
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 118, false, []byte("tail-data")))
	events := inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 100, false, []byte("GET / HTTP/1.1\r\n\r\n")))
	if len(events) == 0 || !strings.Contains(messages(events), "GET / HTTP/1.1") {
		t.Fatalf("handshakeless request was not recovered: %+v", events)
	}
}

func TestHandshakelessOutOfOrderHTTP(t *testing.T) {
	i := New(Options{})
	request := []byte("GET /split HTTP/1.1\r\nHost: test\r\n\r\n")
	cut := 12
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, uint32(100+cut), false, request[cut:]))
	events := inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 100, false, request[:cut]))
	text := messages(events)
	if !strings.Contains(text, "GET /split HTTP/1.1") || !strings.Contains(text, "Host: test") {
		t.Fatalf("handshakeless out-of-order events:\n%s", text)
	}
}

func TestTCPGapDoesNotExposeLaterRequest(t *testing.T) {
	i := New(Options{})
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 50, true, nil))
	events := inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 500, false, []byte("GET /secret HTTP/1.1\r\n\r\n")))
	if len(events) != 0 {
		t.Fatalf("request beyond a gap was emitted: %v", events)
	}
}

func TestTLSFragmentedRecordsAndHandshakes(t *testing.T) {
	wire := tlsClientHelloRecords("sni.example.test", []int{2, 7, 10000})
	i := New(Options{})
	inspectOne(i, tcpFrame(t, true, "2001:db8::1", "2001:db8::2", 44444, 443, 9000, true, nil))
	var events []Event
	for index, b := range wire {
		events = append(events, inspectOne(i, tcpFrame(t, true, "2001:db8::1", "2001:db8::2", 44444, 443, uint32(9001+index), false, []byte{b}))...)
	}
	if len(events) != 1 || events[0].Protocol != "TLS" || !strings.Contains(events[0].Message, "sni.example.test") {
		t.Fatalf("fragmented ClientHello events: %+v", events)
	}
	if events[0].Source != "[2001:db8::1]:44444" || events[0].Destination != "[2001:db8::2]:443" {
		t.Fatalf("IPv6 endpoints: %+v", events[0])
	}
}

func TestClientHelloSessionIDAndSNI(t *testing.T) {
	sessionID := []byte{0x00, 0x01, 0x02, 0x03, 0x7f, 0x80, 0xfe, 0xff}
	handshake := completeClientHelloWithSession("session.example.test", sessionID, true)
	wire := tlsRecord(22, handshake)
	i := New(Options{})
	var events []Event
	for index, value := range wire {
		frame := tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 44444, 443, uint32(1001+index), false, []byte{value})
		events = append(events, inspectOne(i, frame)...)
	}
	if len(events) != 1 {
		t.Fatalf("ClientHello events = %+v", events)
	}
	wantID := hex.EncodeToString(sessionID)
	if events[0].SessionID != wantID || events[0].ServerName != "session.example.test" {
		t.Fatalf("structured metadata = %+v", events[0])
	}
	if !strings.Contains(events[0].Message, "SNI: session.example.test") || !strings.Contains(events[0].Message, "Session ID: "+wantID) {
		t.Fatalf("log message = %q", events[0].Message)
	}
}

func TestClientHelloSessionIDWithoutSNI(t *testing.T) {
	sessionID := []byte{0xde, 0xad, 0xbe, 0xef}
	handshake := completeClientHelloWithSession("", sessionID, false)
	events := inspectOne(New(Options{}), tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 44444, 443, 1, false, tlsRecord(22, handshake)))
	if len(events) != 1 || events[0].SessionID != "deadbeef" || events[0].ServerName != "" {
		t.Fatalf("session-only ClientHello events = %+v", events)
	}
}

func TestFragmentedServerHelloSessionID(t *testing.T) {
	sessionID := []byte{0x10, 0x20, 0x30, 0x40, 0x50}
	body := make([]byte, 34)
	copy(body, []byte{0x03, 0x03})
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0x13, 0x01, 0) // cipher suite and null compression
	handshake := []byte{2, 0, 0, byte(len(body))}
	handshake = append(handshake, body...)
	wire := tlsRecord(22, handshake)

	i := New(Options{})
	var events []Event
	for index, value := range wire {
		frame := tcpFrame(t, false, "10.0.0.2", "10.0.0.1", 443, 44444, uint32(2001+index), false, []byte{value})
		events = append(events, inspectOne(i, frame)...)
	}
	if len(events) != 1 || events[0].SessionID != "1020304050" || !strings.Contains(events[0].Message, "ServerHello Session ID: 1020304050") {
		t.Fatalf("ServerHello events = %+v", events)
	}
}

func TestTLSHelloRejectsOversizedAndTruncatedSessionID(t *testing.T) {
	client := completeClientHelloWithSession("example.test", make([]byte, 33), true)
	if _, ok := clientHelloInfo(client[4:]); ok {
		t.Fatal("accepted a 33-byte ClientHello session ID")
	}
	serverBody := make([]byte, 35)
	serverBody[34] = 32 // Declared session ID is absent.
	server := append([]byte{2, 0, 0, byte(len(serverBody))}, serverBody...)
	for length := 4; length < len(server); length++ {
		_ = inspectOne(New(Options{}), tcpFrame(t, false, "10.0.0.2", "10.0.0.1", 443, 44444, 1, false, tlsRecord(22, server[:length])))
	}
	if _, ok := serverHelloInfo(serverBody); ok {
		t.Fatal("accepted truncated ServerHello session ID")
	}
}

func TestMalformedTLSNeverPanicsOrInventsSNI(t *testing.T) {
	hello := completeClientHello("example.test")
	for length := 0; length <= len(hello); length++ {
		_, _ = clientHelloSNI(hello[:length])
	}
	mutations := [][]byte{
		{0x16, 0x03},
		{0x16, 0x03, 0x03, 0xff, 0xff, 1, 0, 0, 0},
		{0x16, 0x03, 0x03, 0, 4, 1, 0xff, 0xff, 0xff},
		{0xff, 0xff, 0xff, 0xff, 0xff},
	}
	for _, wire := range mutations {
		i := New(Options{})
		events := inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 443, 1, false, wire))
		if len(events) != 0 {
			t.Errorf("malformed TLS %x: %v", wire, events)
		}
	}
}

func TestUDPDNSQueryResponseAndIPv6(t *testing.T) {
	i := New(Options{})
	query := dnsMessage(t, false, "one.example", "two.example")
	events := inspectOne(i, udpFrame(t, false, "10.0.0.1", "10.0.0.2", 5353, 53, query))
	if len(events) != 1 || !strings.Contains(events[0].Message, "query: one.example, two.example") {
		t.Fatalf("UDP query: %+v", events)
	}
	response := dnsMessage(t, true, "v6.example")
	events = inspectOne(i, udpFrame(t, true, "2001:db8::2", "2001:db8::1", 53, 5353, response))
	if len(events) != 1 || !strings.Contains(events[0].Message, "response: v6.example") {
		t.Fatalf("UDP IPv6 response: %+v", events)
	}
}

func TestTCPDNSFramingAcrossSegments(t *testing.T) {
	query := dnsMessage(t, false, "tcp.example")
	response := dnsMessage(t, true, "answer.example")
	wire := make([]byte, 2+len(query)+2+len(response))
	binary.BigEndian.PutUint16(wire, uint16(len(query)))
	copy(wire[2:], query)
	offset := 2 + len(query)
	binary.BigEndian.PutUint16(wire[offset:], uint16(len(response)))
	copy(wire[offset+2:], response)

	i := New(Options{})
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 5353, 53, 100, true, nil))
	cuts := []int{1, 2, 11, len(query) + 2, len(wire)}
	previous := 0
	var events []Event
	for _, cut := range cuts {
		if cut < previous || cut > len(wire) {
			t.Fatal("bad test cut")
		}
		payload := wire[previous:cut]
		events = append(events, inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 5353, 53, uint32(101+previous), false, payload))...)
		previous = cut
	}
	text := messages(events)
	if !strings.Contains(text, "query: tcp.example") || !strings.Contains(text, "response: answer.example") {
		t.Fatalf("TCP DNS events:\n%s", text)
	}
}

func TestMalformedDNS(t *testing.T) {
	i := New(Options{})
	for size := 0; size < 128; size++ {
		payload := bytes.Repeat([]byte{0xff}, size)
		_ = inspectOne(i, udpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 53, payload))
	}
}

func TestFlowExpirationAndLimit(t *testing.T) {
	i := New(Options{FlowIdleTimeout: time.Minute, MaxFlows: 2})
	for port := uint16(1001); port <= 1003; port++ {
		now := testNow.Add(time.Duration(port) * time.Second)
		i.Inspect(tcpFrame(t, false, "10.0.0.1", "10.0.0.2", port, 80, 1, true, nil), layers.LinkTypeEthernet, now)
	}
	if i.FlowCount() != 2 {
		t.Fatalf("flow limit: got %d", i.FlowCount())
	}
	// Oldest (1001) was evicted, and a reverse-direction packet does not add a
	// second flow for an existing tuple.
	i.Inspect(tcpFrame(t, false, "10.0.0.2", "10.0.0.1", 80, 1002, 1, false, []byte("x")), layers.LinkTypeEthernet, testNow.Add(1003*time.Second))
	if i.FlowCount() != 2 {
		t.Fatalf("reverse direction changed flow count: %d", i.FlowCount())
	}
	if removed := i.Expire(testNow.Add(1003*time.Second + time.Minute)); removed != 2 || i.FlowCount() != 0 {
		t.Fatalf("expiration removed=%d count=%d", removed, i.FlowCount())
	}
}

func TestBufferedMemoryAndEventLimits(t *testing.T) {
	i := New(Options{MaxFlows: 3, MaxFlowBytes: 128, MaxStreamBuffer: 64, MaxEventsPerFrame: 3})
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 0, true, nil))
	for n := 0; n < 20; n++ {
		payload := bytes.Repeat([]byte{byte(n)}, 16)
		frame := tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, uint32(1000+n*32), false, payload)
		inspectOne(i, frame)
		inspectOne(i, frame) // retransmission
		for _, f := range i.flows {
			if got := f.bufferedBytes(); got > 128 {
				t.Fatalf("flow buffered %d bytes, limit 128", got)
			}
			if got := f.streams[0].pendingSize; got > 64 {
				t.Fatalf("stream pending %d bytes, limit 64", got)
			}
		}
	}

	other := New(Options{MaxEventsPerFrame: 3})
	request := []byte("GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n")
	events := inspectOne(other, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 80, 1, false, request))
	if len(events) != 3 {
		t.Fatalf("event limit: got %d events", len(events))
	}
}

func TestTotalBufferedMemoryLimitAndAccounting(t *testing.T) {
	i := New(Options{MaxFlows: 4, MaxFlowBytes: 64, MaxTotalBytes: 96, MaxStreamBuffer: 64})
	for index, port := range []uint16{1001, 1002} {
		frame := tcpFrame(t, false, "10.0.0.1", "10.0.0.2", port, 80, 1000, false, bytes.Repeat([]byte{byte('x' + index)}, 128))
		inspectOne(i, frame)
	}
	if got := i.BufferedBytes(); got > 96 {
		t.Fatalf("total buffered bytes = %d, limit 96", got)
	}
	total := 0
	for _, f := range i.flows {
		total += f.bufferedBytes()
	}
	if total != i.BufferedBytes() {
		t.Fatalf("accounting = %d, actual = %d", i.BufferedBytes(), total)
	}
	if removed := i.Expire(testNow.Add(time.Hour)); removed != 2 || i.BufferedBytes() != 0 {
		t.Fatalf("expiration removed=%d buffered=%d", removed, i.BufferedBytes())
	}
}

func TestBufferedAccountingOnEvictionAndReset(t *testing.T) {
	i := New(Options{MaxFlows: 1, MaxFlowBytes: 128, MaxTotalBytes: 128, MaxStreamBuffer: 64})
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1001, 80, 1000, false, bytes.Repeat([]byte{'x'}, 64)))
	if i.BufferedBytes() != 64 {
		t.Fatalf("initial buffered = %d", i.BufferedBytes())
	}
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1002, 80, 2000, false, bytes.Repeat([]byte{'y'}, 32)))
	if i.BufferedBytes() != 32 || i.FlowCount() != 1 {
		t.Fatalf("after eviction buffered=%d flows=%d", i.BufferedBytes(), i.FlowCount())
	}
	// A new SYN on the same tuple releases the previous incarnation's buffers.
	inspectOne(i, tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1002, 80, 5000, true, nil))
	if i.BufferedBytes() != 0 {
		t.Fatalf("after SYN reset buffered=%d", i.BufferedBytes())
	}
}

func TestArbitraryMalformedFrames(t *testing.T) {
	valid := tcpFrame(t, false, "10.0.0.1", "10.0.0.2", 1234, 443, 1, false, tlsClientHelloRecords("example.test", []int{10000}))
	i := New(Options{})
	for length := 0; length <= len(valid); length++ {
		_ = inspectOne(i, valid[:length])
	}
	random := rand.New(rand.NewSource(1))
	for n := 0; n < 500; n++ {
		frame := make([]byte, random.Intn(256))
		_, _ = random.Read(frame)
		_ = inspectOne(i, frame)
	}
}

func tlsClientHelloRecords(name string, recordSizes []int) []byte {
	handshake := completeClientHello(name)
	var wire []byte
	for offset := 0; offset < len(handshake); {
		size := len(handshake) - offset
		if len(recordSizes) > 0 {
			size = min(size, recordSizes[0])
			recordSizes = recordSizes[1:]
		}
		if size <= 0 {
			size = len(handshake) - offset
		}
		record := []byte{0x16, 0x03, 0x03, byte(size >> 8), byte(size)}
		record = append(record, handshake[offset:offset+size]...)
		wire = append(wire, record...)
		offset += size
	}
	return wire
}

func completeClientHello(name string) []byte {
	return completeClientHelloWithSession(name, nil, true)
}

func completeClientHelloWithSession(name string, sessionID []byte, includeSNI bool) []byte {
	body := make([]byte, 34)
	copy(body, []byte{0x03, 0x03})
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0, 2, 0x13, 0x01) // one cipher suite
	body = append(body, 1, 0)             // one null compression
	if includeSNI {
		serverName := []byte(name)
		extensionData := []byte{byte((len(serverName) + 3) >> 8), byte(len(serverName) + 3), 0, byte(len(serverName) >> 8), byte(len(serverName))}
		extensionData = append(extensionData, serverName...)
		extension := []byte{0, 0, byte(len(extensionData) >> 8), byte(len(extensionData))}
		extension = append(extension, extensionData...)
		body = append(body, byte(len(extension)>>8), byte(len(extension)))
		body = append(body, extension...)
	}
	handshake := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(handshake, body...)
}

func tlsRecord(contentType byte, handshake []byte) []byte {
	record := []byte{contentType, 0x03, 0x03, byte(len(handshake) >> 8), byte(len(handshake))}
	return append(record, handshake...)
}

func FuzzInspect(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		i := New(Options{MaxFlows: 4, MaxFlowBytes: 1024, MaxStreamBuffer: 256, MaxEventsPerFrame: 4})
		i.Inspect(data, layers.LinkTypeEthernet, testNow)
		i.Inspect(data, layers.LinkTypeRaw, testNow.Add(time.Second))
		i.Expire(testNow.Add(time.Hour))
	})
}

func FuzzClientHelloAndDNS(f *testing.F) {
	f.Add(completeClientHello("example.test"))
	f.Add([]byte{0x16, 0x03, 0x03, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = clientHelloSNI(data)
		_, _ = serverHelloInfo(data)
		emitter := eventEmitter{limit: 4}
		emitDNS(data, "DNS", "source", "destination", &emitter)
	})
}
