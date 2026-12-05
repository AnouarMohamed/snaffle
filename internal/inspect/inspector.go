// Package inspect provides bounded, best-effort application protocol inspection
// for captured packets. It deliberately reports only complete protocol items;
// an incomplete or ambiguous byte stream is buffered or discarded, not guessed.
package inspect

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// Event is one complete observation from a packet or reassembled stream.
type Event struct {
	Protocol    string
	Source      string
	Destination string
	Message     string
	Heuristic   bool
	ServerName  string // TLS SNI, when present
	SessionID   string // TLS session/legacy session ID as lowercase hexadecimal
}

// Options controls flow lifetime and memory/output limits. Non-positive values
// select defaults. MaxFlowBytes applies per flow and MaxTotalBytes applies
// across every flow owned by the Inspector.
type Options struct {
	FlowIdleTimeout   time.Duration
	MaxFlows          int
	MaxFlowBytes      int
	MaxTotalBytes     int
	MaxStreamBuffer   int
	MaxEventsPerFrame int
}

const (
	defaultFlowIdleTimeout = 2 * time.Minute
	defaultMaxFlows        = 1024
	defaultMaxFlowBytes    = 4 << 20
	// DefaultMaxTotalBytes bounds buffered application data per Inspector.
	DefaultMaxTotalBytes   = 16 << 20
	defaultMaxStreamBuffer = 256 << 10
	defaultMaxEvents       = 32
	maxMessageBytes        = 512
)

// Inspector keeps reassembly state for one packet source. It is not safe for
// concurrent use.
type Inspector struct {
	opts     Options
	flows    map[flowKey]*flow
	buffered int
}

type flowKey struct {
	aIP, bIP     string
	aPort, bPort uint16
	network      uint8
}

type flow struct {
	key      flowKey
	lastUsed time.Time
	streams  [2]tcpStream
	owner    *Inspector
	base     int // owner.buffered includes this many bytes from this flow.
}

// New constructs an Inspector with sane defaults for unspecified limits.
func New(o Options) *Inspector {
	if o.FlowIdleTimeout <= 0 {
		o.FlowIdleTimeout = defaultFlowIdleTimeout
	}
	if o.MaxFlows <= 0 {
		o.MaxFlows = defaultMaxFlows
	}
	if o.MaxFlowBytes <= 0 {
		o.MaxFlowBytes = defaultMaxFlowBytes
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if o.MaxStreamBuffer <= 0 {
		o.MaxStreamBuffer = defaultMaxStreamBuffer
	}
	if o.MaxEventsPerFrame <= 0 {
		o.MaxEventsPerFrame = defaultMaxEvents
	}
	return &Inspector{opts: o, flows: make(map[flowKey]*flow)}
}

// Inspect examines one link-layer frame. Malformed input is ignored. The
// returned slice is owned by the caller and contains at most the configured
// number of events.
func (i *Inspector) Inspect(frame []byte, lt layers.LinkType, now time.Time) (events []Event) {
	if i == nil || len(frame) == 0 {
		return nil
	}
	// gopacket decoders are defensive, but inspection must remain safe even if
	// a decoder or a future parser encounters an unexpected malformed layer.
	defer func() {
		if recover() != nil {
			events = nil
		}
	}()

	p := gopacket.NewPacket(frame, lt, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	nl := p.NetworkLayer()
	if nl == nil {
		return nil
	}
	var network uint8
	switch nl.(type) {
	case *layers.IPv4:
		network = 4
	case *layers.IPv6:
		network = 6
	default:
		return nil
	}

	srcIP, dstIP := nl.NetworkFlow().Src().String(), nl.NetworkFlow().Dst().String()
	emitter := eventEmitter{events: make([]Event, 0, 4), limit: i.opts.MaxEventsPerFrame}

	switch tl := p.TransportLayer().(type) {
	case *layers.UDP:
		src := endpoint(srcIP, uint16(tl.SrcPort))
		dst := endpoint(dstIP, uint16(tl.DstPort))
		if tl.SrcPort == 53 || tl.DstPort == 53 {
			emitDNS(tl.Payload, "DNS", src, dst, &emitter)
			return emitter.events
		}
		emitDatagramCredentials(tl.Payload, src, dst, &emitter)
		return emitter.events
	case *layers.TCP:
		if len(tl.Payload) == 0 && !tl.SYN {
			return nil
		}
		key := makeFlowKey(network, srcIP, dstIP, uint16(tl.SrcPort), uint16(tl.DstPort))
		direction := 0
		if srcIP != key.aIP || uint16(tl.SrcPort) != key.aPort {
			direction = 1
		}
		f := i.flows[key]
		if f == nil {
			f = i.addFlow(key, now)
		}
		f.base = f.bufferedBytes()
		defer func() {
			i.buffered += f.bufferedBytes() - f.base
		}()
		if tl.SYN && !tl.ACK &&
			(!f.streams[direction].synSeen || f.streams[direction].synSeq != tl.Seq) {
			// A new SYN on the same four-tuple starts a new incarnation. A
			// retransmitted SYN, however, must not rewind established state.
			f.reset()
		}
		if now.After(f.lastUsed) {
			f.lastUsed = now
		}
		i.inspectTCP(f, direction, tl, &emitter)
		return emitter.events
	default:
		return nil
	}
}

// Expire removes flows idle for at least FlowIdleTimeout and returns the
// number removed. Packets with timestamps older than a flow's last packet do
// not move its idle deadline backwards.
func (i *Inspector) Expire(now time.Time) int {
	if i == nil {
		return 0
	}
	removed := 0
	for key, f := range i.flows {
		idle := now.Sub(f.lastUsed)
		if idle >= i.opts.FlowIdleTimeout && idle >= 0 {
			i.buffered -= f.bufferedBytes()
			delete(i.flows, key)
			removed++
		}
	}
	return removed
}

// FlowCount returns the current number of TCP flows.
func (i *Inspector) FlowCount() int {
	if i == nil {
		return 0
	}
	return len(i.flows)
}

// BufferedBytes returns the application bytes currently retained across flows.
func (i *Inspector) BufferedBytes() int {
	if i == nil {
		return 0
	}
	return i.buffered
}

func (i *Inspector) addFlow(key flowKey, now time.Time) *flow {
	if len(i.flows) >= i.opts.MaxFlows {
		var oldestKey flowKey
		var oldest time.Time
		first := true
		for k, f := range i.flows {
			if first || f.lastUsed.Before(oldest) {
				oldestKey, oldest, first = k, f.lastUsed, false
			}
		}
		if !first {
			i.buffered -= i.flows[oldestKey].bufferedBytes()
			delete(i.flows, oldestKey)
		}
	}
	f := &flow{key: key, lastUsed: now, owner: i}
	f.streams[0].source = endpoint(key.aIP, key.aPort)
	f.streams[0].destination = endpoint(key.bIP, key.bPort)
	f.streams[1].source = endpoint(key.bIP, key.bPort)
	f.streams[1].destination = endpoint(key.aIP, key.aPort)
	i.flows[key] = f
	return f
}

func (f *flow) reset() {
	f.streams[0].reset()
	f.streams[1].reset()
}

func (f *flow) bufferedBytes() int {
	return f.streams[0].bufferedBytes() + f.streams[1].bufferedBytes()
}

func (f *flow) canBuffer(additional, maxFlow int) bool {
	if additional < 0 || f.bufferedBytes()+additional > maxFlow {
		return false
	}
	if f.owner == nil {
		return true
	}
	// During one Inspect call, global accounting is finalized by a defer. The
	// base adjustment makes successive allocations in that call see new usage.
	currentTotal := f.owner.buffered + f.bufferedBytes() - f.base
	return currentTotal >= 0 && additional <= f.owner.opts.MaxTotalBytes-currentTotal
}

func (i *Inspector) inspectTCP(f *flow, direction int, tcp *layers.TCP, emitter *eventEmitter) {
	s := &f.streams[direction]
	if tcp.SYN && (!s.synSeen || s.synSeq != tcp.Seq) {
		s.next = tcp.Seq + 1
		s.initialized = true
		s.synSeen = true
		s.synSeq = tcp.Seq
	}
	if len(tcp.Payload) == 0 || s.broken {
		return
	}
	seq := tcp.Seq
	if tcp.SYN {
		seq++
	}
	dns := tcp.SrcPort == 53 || tcp.DstPort == 53
	http := isHTTPPort(tcp.SrcPort) || isHTTPPort(tcp.DstPort)
	tls := isTLSPort(tcp.SrcPort) || isTLSPort(tcp.DstPort)
	hints := protocolHints{dns: dns, http: http, tls: tls}
	if !s.initialized {
		// With no SYN, a recognizable protocol start is safe to anchor on. If
		// the first observed bytes look like a continuation, retain them until
		// an earlier segment arrives instead of inventing a protocol item.
		s.next = seq
		s.initialized = true
		if !tcp.SYN && !likelyProtocolStart(tcp.Payload, hints) {
			s.uncertain = true
			s.insert(f, seq, tcp.Payload, i.opts.MaxStreamBuffer, i.opts.MaxFlowBytes)
			return
		}
	}

	ready := func(data []byte) {
		if len(data) == 0 || s.broken {
			return
		}
		s.feed(f, data, hints, i.opts.MaxStreamBuffer, i.opts.MaxFlowBytes, emitter)
	}

	payload := tcp.Payload
	if s.uncertain {
		// Until a recognizable application start arrives, retain bytes without
		// emitting them and allow an earlier sequence to extend the buffer back.
		if seqLess(seq, s.next) {
			s.next = seq
		}
		s.insert(f, seq, payload, i.opts.MaxStreamBuffer, i.opts.MaxFlowBytes)
		for _, segment := range s.pending {
			if segment.seq != s.next {
				continue
			}
			if likelyProtocolStart(segment.data, hints) {
				s.uncertain = false
				s.drain(ready)
			}
			break
		}
		return
	}
	if seqLess(seq, s.next) {
		delivered := int(s.next - seq)
		if delivered >= len(payload) {
			return
		}
		payload = payload[delivered:]
		seq = s.next
	}
	if seq == s.next {
		ready(payload)
		s.next += uint32(len(payload))
		s.drain(ready)
		return
	}
	s.insert(f, seq, payload, i.opts.MaxStreamBuffer, i.opts.MaxFlowBytes)
	s.drain(ready)
}

func makeFlowKey(network uint8, srcIP, dstIP string, srcPort, dstPort uint16) flowKey {
	a := srcIP + "\x00" + strconv.Itoa(int(srcPort))
	b := dstIP + "\x00" + strconv.Itoa(int(dstPort))
	if a <= b {
		return flowKey{network: network, aIP: srcIP, aPort: srcPort, bIP: dstIP, bPort: dstPort}
	}
	return flowKey{network: network, aIP: dstIP, aPort: dstPort, bIP: srcIP, bPort: srcPort}
}

func endpoint(ip string, port uint16) string {
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

func isHTTPPort(port layers.TCPPort) bool {
	switch port {
	case 80, 8000, 8008, 8080, 8081, 8088, 8888:
		return true
	}
	return false
}

func isTLSPort(port layers.TCPPort) bool {
	switch port {
	case 443, 4443, 8443, 853, 993, 995, 465:
		return true
	}
	return false
}

// likelyProtocolStart recognizes both complete and partial protocol prefixes.
// Port hints alone are insufficient: the first observed segment may be from
// the middle of an existing stream.
func likelyProtocolStart(data []byte, hints protocolHints) bool {
	if len(data) == 0 {
		return false
	}
	if hints.dns {
		return true
	}
	if hints.tls || !hints.http {
		prefix := []byte{0x16, 0x03, 0x03}
		n := min(len(data), len(prefix))
		if bytes.Equal(data[:n], prefix[:n]) {
			return len(data) < 3 || data[2] <= 4
		}
	}
	if hints.http || !hints.tls {
		for _, method := range httpMethods {
			candidate := []byte(method)
			n := min(len(data), len(candidate))
			if bytes.Equal(data[:n], candidate[:n]) {
				return true
			}
		}
		response := []byte("HTTP/")
		n := min(len(data), len(response))
		if bytes.Equal(data[:n], response[:n]) {
			return true
		}
	}
	return false
}

type eventEmitter struct {
	events []Event
	limit  int
}

func (e *eventEmitter) emit(protocol, source, destination, message string, heuristic bool) {
	if e.limit <= 0 || len(e.events) >= e.limit {
		return
	}
	message = printable(message, maxMessageBytes)
	if message == "" {
		return
	}
	if !heuristic {
		if _, ok := credentialKeyword(message); ok {
			heuristic = true
			message = "heuristic: credential-like data: " + message
		}
	}
	if heuristic && !strings.Contains(strings.ToLower(message), "heuristic") {
		message = "heuristic: " + message
	}
	e.events = append(e.events, Event{
		Protocol: protocol, Source: source, Destination: destination,
		Message: printable(message, maxMessageBytes), Heuristic: heuristic,
	})
}

func printable(s string, limit int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(min(len(s), limit))
	for _, r := range s {
		if b.Len() >= limit {
			break
		}
		if r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			r = '.'
		}
		text := string(r)
		if b.Len()+len(text) > limit {
			break
		}
		b.WriteString(text)
	}
	if len(s) > b.Len() && b.Len() < limit {
		// The message is ASCII-truncated by the emitter in normal use. Keep a
		// compact indication when arbitrary UTF-8 was shortened.
		return b.String()
	}
	return b.String()
}

// sortedFlows is used only by tests and diagnostics to make eviction behavior
// deterministic to observe without exposing internal flow state.
func (i *Inspector) sortedFlows() []string {
	out := make([]string, 0, len(i.flows))
	for k := range i.flows {
		out = append(out, fmt.Sprintf("%s:%d-%s:%d", k.aIP, k.aPort, k.bIP, k.bPort))
	}
	sort.Strings(out)
	return out
}
