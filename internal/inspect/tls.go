package inspect

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const maxTLSRecord = 18432 + 2048

type tlsParser struct {
	handshake []byte
}

type tlsHelloInfo struct {
	serverName string
	sessionID  []byte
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
			if len(s.buf)+len(s.tls.handshake)+len(record) > maxStream || !f.canBuffer(len(record), maxFlow) {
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
		var kind string
		var info tlsHelloInfo
		var ok bool
		switch h[0] {
		case 1: // ClientHello
			kind = "ClientHello"
			info, ok = clientHelloInfo(h[4:total])
		case 2: // ServerHello
			kind = "ServerHello"
			info, ok = serverHelloInfo(h[4:total])
		}
		if ok {
			s.emitTLSHello(kind, info, emitter)
		}
		if total == len(h) {
			s.tls.handshake = nil
		} else {
			s.tls.handshake = s.tls.handshake[total:]
		}
	}
}

func (s *tcpStream) emitTLSHello(kind string, info tlsHelloInfo, emitter *eventEmitter) {
	parts := make([]string, 0, 2)
	if info.serverName != "" {
		parts = append(parts, "SNI: "+info.serverName)
	}
	sessionID := hex.EncodeToString(info.sessionID)
	if sessionID != "" {
		parts = append(parts, "Session ID: "+sessionID)
	}
	if len(parts) == 0 {
		return
	}
	before := len(emitter.events)
	emitter.emit("TLS", s.source, s.destination, kind+" "+strings.Join(parts, ", "), false)
	if len(emitter.events) > before {
		event := &emitter.events[len(emitter.events)-1]
		event.ServerName = info.serverName
		event.SessionID = sessionID
	}
}

func (s *tcpStream) failTLS() {
	s.broken = true
	s.clearApplicationBuffers()
}

// helloSessionID parses the fields shared by ClientHello and ServerHello:
// legacy_version, random, and session ID. TLS limits the ID to 32 bytes.
func helloSessionID(hello []byte) (tlsHelloInfo, int, bool) {
	if len(hello) < 35 { // version + random + session-ID length
		return tlsHelloInfo{}, 0, false
	}
	sessionLength := int(hello[34])
	if sessionLength > 32 || sessionLength > len(hello)-35 {
		return tlsHelloInfo{}, 0, false
	}
	info := tlsHelloInfo{sessionID: hello[35 : 35+sessionLength]}
	return info, 35 + sessionLength, true
}

// clientHelloInfo parses a complete ClientHello body. Every packet-controlled
// offset is checked before use; malformed messages return no metadata.
func clientHelloInfo(hello []byte) (tlsHelloInfo, bool) {
	info, offset, ok := helloSessionID(hello)
	if !ok {
		return tlsHelloInfo{}, false
	}

	// Cipher suites.
	if len(hello)-offset < 2 {
		return tlsHelloInfo{}, false
	}
	cipherLength := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	offset += 2
	if cipherLength == 0 || cipherLength%2 != 0 || cipherLength > len(hello)-offset {
		return tlsHelloInfo{}, false
	}
	offset += cipherLength

	// Compression methods.
	if offset >= len(hello) {
		return tlsHelloInfo{}, false
	}
	compressionLength := int(hello[offset])
	offset++
	if compressionLength == 0 || compressionLength > len(hello)-offset {
		return tlsHelloInfo{}, false
	}
	offset += compressionLength

	// Extensions are optional. A session ID is useful even without SNI.
	if offset == len(hello) {
		return info, true
	}
	if len(hello)-offset < 2 {
		return tlsHelloInfo{}, false
	}
	extensionsLength := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	offset += 2
	if extensionsLength != len(hello)-offset {
		return tlsHelloInfo{}, false
	}
	for offset < len(hello) {
		if len(hello)-offset < 4 {
			return tlsHelloInfo{}, false
		}
		extensionType := binary.BigEndian.Uint16(hello[offset : offset+2])
		extensionLength := int(binary.BigEndian.Uint16(hello[offset+2 : offset+4]))
		offset += 4
		if extensionLength > len(hello)-offset {
			return tlsHelloInfo{}, false
		}
		if extensionType == 0 {
			name, ok := serverNameExtension(hello[offset : offset+extensionLength])
			if !ok {
				return tlsHelloInfo{}, false
			}
			info.serverName = name
		}
		offset += extensionLength
	}
	return info, true
}

// serverHelloInfo parses a complete ServerHello body, including its echoed
// session ID. Extensions are bounds-checked but otherwise not interpreted.
func serverHelloInfo(hello []byte) (tlsHelloInfo, bool) {
	info, offset, ok := helloSessionID(hello)
	if !ok || len(hello)-offset < 3 {
		return tlsHelloInfo{}, false
	}
	offset += 3 // selected cipher suite and compression method
	if offset == len(hello) {
		return info, true
	}
	if len(hello)-offset < 2 {
		return tlsHelloInfo{}, false
	}
	extensionsLength := int(binary.BigEndian.Uint16(hello[offset : offset+2]))
	offset += 2
	if extensionsLength != len(hello)-offset {
		return tlsHelloInfo{}, false
	}
	for offset < len(hello) {
		if len(hello)-offset < 4 {
			return tlsHelloInfo{}, false
		}
		extensionLength := int(binary.BigEndian.Uint16(hello[offset+2 : offset+4]))
		offset += 4
		if extensionLength > len(hello)-offset {
			return tlsHelloInfo{}, false
		}
		offset += extensionLength
	}
	return info, true
}

// clientHelloSNI retains the small parser API used by fuzz/regression tests.
func clientHelloSNI(hello []byte) (string, bool) {
	info, ok := clientHelloInfo(hello)
	if !ok || info.serverName == "" {
		return "", false
	}
	return info.serverName, true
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
