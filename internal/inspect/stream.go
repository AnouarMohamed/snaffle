package inspect

import (
	"bytes"
	"sort"
)

type protocolKind uint8

const (
	protocolUnknown protocolKind = iota
	protocolGeneric
	protocolDNS
	protocolHTTP
	protocolTLS
)

type protocolHints struct {
	dns, http, tls bool
}

type pendingSegment struct {
	seq  uint32
	data []byte
}

type tcpStream struct {
	source, destination string

	initialized bool
	uncertain   bool // first observed bytes may be a mid-stream continuation
	synSeen     bool
	synSeq      uint32
	next        uint32
	pending     []pendingSegment
	pendingSize int

	kind protocolKind
	buf  []byte

	http httpParser
	tls  tlsParser
	cred credentialParser

	// broken suppresses all application output after a stream exceeds its
	// limits or is definitively malformed. Credential scanning is stopped too,
	// so fragments before and after a gap can never be presented as one item.
	broken bool
}

func (s *tcpStream) reset() {
	source, destination := s.source, s.destination
	*s = tcpStream{source: source, destination: destination}
}

func (s *tcpStream) bufferedBytes() int {
	return s.pendingSize + len(s.buf) + len(s.tls.handshake) + len(s.http.body) + len(s.cred.line)
}

func seqLess(a, b uint32) bool { return int32(a-b) < 0 }

// insert stores only bytes not already delivered or buffered. Overlaps are
// split around existing ranges, making retransmission memory consumption
// idempotent and ensuring that the first copy of overlapping data wins.
func (s *tcpStream) insert(f *flow, seq uint32, data []byte, maxStream, maxFlow int) {
	if s.broken || len(data) == 0 {
		return
	}
	if seqLess(seq, s.next) {
		delivered := uint64(s.next - seq)
		if delivered >= uint64(len(data)) {
			return
		}
		data = data[delivered:]
		seq = s.next
	}
	if seq == s.next && !s.uncertain {
		// The caller handles the contiguous fast path. Uncertain streams retain
		// their first observed range until a protocol start is established.
		return
	}

	// Subtract every already-buffered range iteratively. This avoids recursion
	// depth depending on attacker-controlled segment counts.
	pieces := []pendingSegment{{seq: seq, data: data}}
	for _, existing := range s.pending {
		if len(pieces) == 0 {
			break
		}
		remaining := make([]pendingSegment, 0, len(pieces)+1)
		for _, piece := range pieces {
			start := int64(int32(existing.seq - piece.seq))
			end := start + int64(len(existing.data))
			pieceEnd := int64(len(piece.data))
			if end <= 0 || start >= pieceEnd {
				remaining = append(remaining, piece)
				continue
			}
			if start > 0 {
				n := min(start, pieceEnd)
				remaining = append(remaining, pendingSegment{seq: piece.seq, data: piece.data[:n]})
			}
			if end < pieceEnd {
				n := max(end, int64(0))
				remaining = append(remaining, pendingSegment{seq: piece.seq + uint32(n), data: piece.data[n:]})
			}
		}
		pieces = remaining
	}
	for _, piece := range pieces {
		if len(piece.data) == 0 || s.broken {
			continue
		}
		if s.pendingSize+len(piece.data) > maxStream || f.bufferedBytes()+len(piece.data) > maxFlow {
			continue
		}
		copyOfPart := append([]byte(nil), piece.data...)
		s.pending = append(s.pending, pendingSegment{seq: piece.seq, data: copyOfPart})
		s.pendingSize += len(copyOfPart)
	}
	sort.Slice(s.pending, func(a, b int) bool {
		return seqLess(s.pending[a].seq, s.pending[b].seq)
	})
}

func (s *tcpStream) drain(ready func([]byte)) {
	for len(s.pending) > 0 && !s.broken {
		progress := false
		for index, segment := range s.pending {
			end := segment.seq + uint32(len(segment.data))
			if seqLess(segment.seq, s.next) && !seqLess(s.next, end) {
				s.pendingSize -= len(segment.data)
				s.pending = append(s.pending[:index], s.pending[index+1:]...)
				progress = true
				break
			}
			if segment.seq == s.next || (seqLess(segment.seq, s.next) && seqLess(s.next, end)) {
				data := segment.data
				if seqLess(segment.seq, s.next) {
					data = data[s.next-segment.seq:]
				}
				s.next += uint32(len(data))
				s.pendingSize -= len(segment.data)
				s.pending = append(s.pending[:index], s.pending[index+1:]...)
				ready(data)
				progress = true
				break
			}
		}
		if !progress {
			return
		}
	}
}

func (s *tcpStream) feed(f *flow, data []byte, hints protocolHints, maxStream, maxFlow int, emitter *eventEmitter) {
	if s.broken || len(data) == 0 {
		return
	}
	s.cred.feed(f, data, s.source, s.destination, maxStream, maxFlow, emitter)
	if len(s.buf)+len(data) > maxStream || f.bufferedBytes()+len(data) > maxFlow {
		s.broken = true
		s.clearApplicationBuffers()
		return
	}
	s.buf = append(s.buf, data...)

	if s.kind == protocolUnknown {
		s.kind = detectProtocol(s.buf, hints)
		if s.kind == protocolUnknown {
			return
		}
		if s.kind == protocolGeneric {
			s.buf = nil
			return
		}
	}

	switch s.kind {
	case protocolDNS:
		s.parseDNS(emitter)
	case protocolHTTP:
		s.parseHTTP(f, maxFlow, emitter)
	case protocolTLS:
		s.parseTLS(f, maxStream, maxFlow, emitter)
	}
}

func (s *tcpStream) clearApplicationBuffers() {
	s.pending = nil
	s.pendingSize = 0
	s.buf = nil
	s.tls.handshake = nil
	s.http.body = nil
	s.cred.line = nil
}

func (s *tcpStream) consume(n int) {
	if n <= 0 {
		return
	}
	if n >= len(s.buf) {
		s.buf = nil
		return
	}
	s.buf = s.buf[n:]
}

func detectProtocol(data []byte, hints protocolHints) protocolKind {
	if hints.dns {
		return protocolDNS
	}
	if hints.http {
		return protocolHTTP
	}
	if hints.tls {
		return protocolTLS
	}
	if len(data) == 0 {
		return protocolUnknown
	}
	if data[0] == 0x16 {
		if len(data) < 3 {
			return protocolUnknown
		}
		if data[1] == 0x03 && data[2] <= 4 {
			return protocolTLS
		}
		return protocolGeneric
	}
	for _, method := range httpMethods {
		candidate := []byte(method)
		n := min(len(data), len(candidate))
		if bytes.Equal(data[:n], candidate[:n]) {
			if len(data) >= len(candidate) {
				return protocolHTTP
			}
			return protocolUnknown
		}
	}
	const response = "HTTP/"
	n := min(len(data), len(response))
	if bytes.Equal(data[:n], []byte(response)[:n]) {
		if len(data) == len(response) {
			return protocolHTTP
		}
		return protocolUnknown
	}
	return protocolGeneric
}
