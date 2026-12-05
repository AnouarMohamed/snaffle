package inspect

import (
	"encoding/binary"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const maxDNSNames = 16

func (s *tcpStream) parseDNS(emitter *eventEmitter) {
	for len(s.buf) >= 2 {
		length := int(binary.BigEndian.Uint16(s.buf[:2]))
		if length == 0 {
			s.consume(2)
			continue
		}
		if len(s.buf) < length+2 {
			return
		}
		message := append([]byte(nil), s.buf[2:length+2]...)
		s.consume(length + 2)
		emitDNS(message, "DNS", s.source, s.destination, emitter)
	}
}

func emitDNS(data []byte, protocol, source, destination string, emitter *eventEmitter) {
	var message layers.DNS
	if err := message.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err != nil {
		return
	}
	names := make([]string, 0, 4)
	seen := make(map[string]struct{})
	add := func(name []byte) {
		if len(names) >= maxDNSNames {
			return
		}
		text := strings.TrimSuffix(string(name), ".")
		if text == "" {
			return
		}
		if _, exists := seen[text]; exists {
			return
		}
		seen[text] = struct{}{}
		names = append(names, text)
	}
	for _, question := range message.Questions {
		add(question.Name)
	}
	// Responses normally repeat the question, but minimal responses need not.
	// Resource-record owner names make those responses useful as well.
	for _, answer := range message.Answers {
		add(answer.Name)
	}
	for _, authority := range message.Authorities {
		add(authority.Name)
	}
	for _, additional := range message.Additionals {
		add(additional.Name)
	}
	if len(names) == 0 {
		return
	}
	kind := "query"
	if message.QR {
		kind = "response"
	}
	emitter.emit(protocol, source, destination, kind+": "+strings.Join(names, ", "), false)
}
