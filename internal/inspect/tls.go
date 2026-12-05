package inspect

import (
	"encoding/binary"
	"strings"
)

const maxTLSRecord = 18432 + 2048

type tlsParser struct {
	handshake []byte
}

func (s *tcpStream) parseTLS(f *flow, maxStream, maxFlow int, emitter *eventEmitter) {
	for !s.broken {
		if len(s.buf) < 5 {
			return
		}
		contentType := s.buf[0]
		if s.buf[1] != 0x03 || s.buf[2] > 4 {
			s.failTLS()
			return
		}
		length := int(binary.BigEndian.Uint16(s.buf[3:5]))
		if length > maxTLSRecord {
			s.failTLS()
			return
		}
		if len(s.buf) < 5+length {
			return
		}
		record := s.buf[5 : 5+length]
		switch contentType {
		case 20, 21, 23: // CCS, alert, application data
		case 22: // handshake
			if len(s.buf)+len(s.tls.handshake)+len(record) > maxStream ||
				f.bufferedBytes()+len(record) > maxFlow {
				s.failTLS()
				return
			}
			s.tls.handshake = append(s.tls.handshake, record...)
		default:
			s.failTLS()
			return
		}
		s.consume(5 + length)
		if contentType != 22 {
			continue
		}
		s.parseTLSHandshakes(maxStream, emitter)
	}
}

func (s *tcpStream) parseTLSHandshakes(maxStream int, emitter *eventEmitter) {
	for len(s.tls.handshake) >= 4 {
		h := s.tls.handshake
		length := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
		if length > maxStream-4 {
			s.failTLS()
			return
		}
		total := length + 4
		if len(h) < total {
			return
		}
		if h[0] == 1 {
			if name, ok := clientHelloSNI(h[4:total]); ok {
				emitter.emit("TLS", s.source, s.destination, "ClientHello SNI: "+name, false)
			}
		}
		if total == len(h) {
			s.tls.handshake = nil
		} else {
			s.tls.handshake = s.tls.handshake[total:]
		}
	}
}

func (s *tcpStream) failTLS() {
	s.broken = true
	s.clearApplicationBuffers()
}

// clientHelloSNI parses a complete ClientHello body. Every packet-controlled
// offset is checked before use; malformed or incomplete messages return no SNI.
func clientHelloSNI(hello []byte) (string, bool) {
	if len(hello) < 34 { // legacy version and random
		return "", false
	}
	offset := 34

	if offset >= len(hello) {
		return "", false
	}
	sessionLength := int(hello[offset])
	offset++
	if sessionLength > len(hello)-offset {
		return "", false
	}
	offset += sessionLength

	if len(hello)-offset < 2 {
		return "", false
	}
	cipherLength := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	offset += 2
	if cipherLength == 0 || cipherLength%2 != 0 || cipherLength > len(hello)-offset {
		return "", false
	}
	offset += cipherLength

	if offset >= len(hello) {
		return "", false
	}
	compressionLength := int(hello[offset])
	offset++
	if compressionLength == 0 || compressionLength > len(hello)-offset {
		return "", false
	}
	offset += compressionLength

	if offset == len(hello) { // Extensions are optional.
		return "", false
	}
	if len(hello)-offset < 2 {
		return "", false
	}
	extensionsLength := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	offset += 2
	if extensionsLength != len(hello)-offset {
		return "", false
	}
	for offset < len(hello) {
		if len(hello)-offset < 4 {
			return "", false
		}
		extensionType := binary.BigEndian.Uint16(hello[offset : offset+2])
		extensionLength := int(binary.BigEndian.Uint16(hello[offset+2 : offset+4]))
		offset += 4
		if extensionLength > len(hello)-offset {
			return "", false
		}
		if extensionType == 0 {
			return serverNameExtension(hello[offset : offset+extensionLength])
		}
		offset += extensionLength
	}
	return "", false
}

func serverNameExtension(extension []byte) (string, bool) {
	if len(extension) < 2 {
		return "", false
	}
	listLength := int(binary.BigEndian.Uint16(extension[:2]))
	if listLength != len(extension)-2 {
		return "", false
	}
	extension = extension[2:]
	for len(extension) > 0 {
		if len(extension) < 3 {
			return "", false
		}
		nameType := extension[0]
		nameLength := int(binary.BigEndian.Uint16(extension[1:3]))
		extension = extension[3:]
		if nameLength == 0 || nameLength > len(extension) {
			return "", false
		}
		if nameType == 0 {
			name := string(extension[:nameLength])
			if nameLength > 253 || !validServerName(name) {
				return "", false
			}
			return name, true
		}
		extension = extension[nameLength:]
	}
	return "", false
}

func validServerName(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return false
		}
	}
	return true
}
