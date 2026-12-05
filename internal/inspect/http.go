package inspect

import (
	"bytes"
	"strconv"
	"strings"
)

var httpMethods = []string{
	"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ",
	"OPTIONS ", "CONNECT ", "TRACE ", "PRI ",
}

var credentialKeywords = []string{
	"password", "passwd", "pass=", "pwd=", "username", "user=",
	"login", "authorization", "token", "secret", "api_key", "apikey", "flag{",
}

const (
	maxHTTPLine       = 16 << 10
	maxBodyPreview    = 2048
	maxCredentialLine = 4096
)

type httpMode uint8

const (
	httpHeaders httpMode = iota
	httpFixedBody
	httpChunkSize
	httpChunkData
	httpChunkDataEnd
	httpChunkTrailer
)

type httpParser struct {
	started       bool
	mode          httpMode
	contentLength int64
	remaining     int64
	chunked       bool
	body          []byte
	truncated     bool
}

func (s *tcpStream) parseHTTP(f *flow, maxFlow int, emitter *eventEmitter) {
	for len(s.buf) > 0 && !s.broken {
		switch s.http.mode {
		case httpFixedBody:
			n := min(int64(len(s.buf)), s.http.remaining)
			s.appendBody(f, s.buf[:n], maxFlow)
			s.consume(int(n))
			s.http.remaining -= n
			if s.http.remaining == 0 {
				s.finishHTTPBody(emitter)
			}
			continue
		case httpChunkData:
			n := min(int64(len(s.buf)), s.http.remaining)
			s.appendBody(f, s.buf[:n], maxFlow)
			s.consume(int(n))
			s.http.remaining -= n
			if s.http.remaining == 0 {
				s.http.mode = httpChunkDataEnd
			}
			continue
		case httpChunkDataEnd:
			if s.buf[0] == '\n' {
				s.consume(1)
				s.http.mode = httpChunkSize
				continue
			}
			if s.buf[0] != '\r' {
				s.failHTTP()
				return
			}
			if len(s.buf) < 2 {
				return
			}
			if s.buf[1] != '\n' {
				s.failHTTP()
				return
			}
			s.consume(2)
			s.http.mode = httpChunkSize
			continue
		}

		line, ok := s.takeLine(maxHTTPLine)
		if !ok {
			if len(s.buf) > maxHTTPLine {
				s.failHTTP()
			}
			return
		}

		switch s.http.mode {
		case httpHeaders:
			if !s.http.started {
				if !validHTTPStart(line) {
					s.failHTTP()
					return
				}
				s.http.started = true
				s.http.contentLength = -1
				s.http.chunked = false
				emitter.emit("HTTP", s.source, s.destination, line, false)
				continue
			}
			if line == "" {
				switch {
				case s.http.chunked:
					s.http.mode = httpChunkSize
					s.http.body = nil
					s.http.truncated = false
				case s.http.contentLength > 0:
					s.http.remaining = s.http.contentLength
					s.http.mode = httpFixedBody
					s.http.body = nil
					s.http.truncated = false
				default:
					s.resetHTTPMessage()
				}
				continue
			}
			name, value, valid := strings.Cut(line, ":")
			if !valid || strings.TrimSpace(name) == "" {
				s.failHTTP()
				return
			}
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			lowerName := strings.ToLower(name)
			// Session material is surfaced separately from generic HTTP headers.
			// Presence does not prove that a credential is valid or replayable.
			switch lowerName {
			case "cookie", "set-cookie", "authorization":
				emitter.emit("session", s.source, s.destination,
					"candidate session credential (replay not verified): "+name+": "+value, true)
			}
			switch lowerName {
			case "content-length":
				length, err := strconv.ParseInt(value, 10, 64)
				if err != nil || length < 0 || length > 1<<34 {
					s.failHTTP()
					return
				}
				s.http.contentLength = length
			case "transfer-encoding":
				if strings.EqualFold(strings.TrimSpace(value), "chunked") {
					s.http.chunked = true
				}
			}
			emitter.emit("HTTP", s.source, s.destination, "Header: "+name+": "+value, false)
		case httpChunkSize:
			if len(line) > 128 {
				s.failHTTP()
				return
			}
			sizeText, _, _ := strings.Cut(line, ";")
			size, err := strconv.ParseUint(strings.TrimSpace(sizeText), 16, 63)
			if err != nil || size > 1<<34 {
				s.failHTTP()
				return
			}
			if size == 0 {
				s.http.mode = httpChunkTrailer
			} else {
				s.http.remaining = int64(size)
				s.http.mode = httpChunkData
			}
		case httpChunkTrailer:
			if line == "" {
				s.finishHTTPBody(emitter)
			}
		}
	}
}

func (s *tcpStream) takeLine(limit int) (string, bool) {
	index := bytes.IndexByte(s.buf, '\n')
	if index < 0 {
		return "", false
	}
	if index > limit {
		s.failHTTP()
		return "", false
	}
	line := strings.TrimSuffix(string(s.buf[:index]), "\r")
	s.consume(index + 1)
	return line, true
}

func (s *tcpStream) failHTTP() {
	s.broken = true
	s.clearApplicationBuffers()
}

func (s *tcpStream) resetHTTPMessage() {
	body := s.http.body
	s.http = httpParser{}
	// Normally finishHTTPBody has already released this. Clearing explicitly
	// also handles a zero-length chunked message.
	if len(body) != 0 {
		s.http.body = nil
	}
}

func (s *tcpStream) appendBody(f *flow, data []byte, maxFlow int) {
	remaining := maxBodyPreview - len(s.http.body)
	if remaining <= 0 {
		if len(data) > 0 {
			s.http.truncated = true
		}
		return
	}
	n := min(len(data), remaining)
	if !f.canBuffer(n, maxFlow) {
		s.http.truncated = true
		return
	}
	s.http.body = append(s.http.body, data[:n]...)
	if n < len(data) {
		s.http.truncated = true
	}
}

func (s *tcpStream) finishHTTPBody(emitter *eventEmitter) {
	if len(s.http.body) > 0 && mostlyPrintable(s.http.body) {
		message := "Body: " + string(s.http.body)
		if s.http.truncated {
			message += " [truncated]"
		}
		emitter.emit("HTTP", s.source, s.destination, message, false)
	}
	s.http.body = nil
	s.resetHTTPMessage()
}

func validHTTPStart(line string) bool {
	if strings.HasPrefix(line, "HTTP/") {
		fields := strings.Fields(line)
		return len(fields) >= 2
	}
	for _, method := range httpMethods {
		if strings.HasPrefix(line, method) {
			return strings.Contains(line, " HTTP/")
		}
	}
	return false
}

func mostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	printableBytes := 0
	for _, b := range data {
		if b >= 0x20 && b != 0x7f || b == '\t' || b == '\r' || b == '\n' {
			printableBytes++
		}
	}
	return printableBytes*100 >= len(data)*85
}

type credentialParser struct {
	line    []byte
	discard bool
}

func (p *credentialParser) feed(f *flow, data []byte, source, destination string, maxStream, maxFlow int, emitter *eventEmitter) {
	lineLimit := min(maxCredentialLine, maxStream)
	for len(data) > 0 {
		index := bytes.IndexByte(data, '\n')
		complete := index >= 0
		part := data
		if complete {
			part = data[:index]
		}
		if !p.discard {
			if len(p.line)+len(part) > lineLimit || !f.canBuffer(len(part), maxFlow) {
				p.line = nil
				p.discard = true
			} else {
				p.line = append(p.line, part...)
			}
		}
		if complete {
			if !p.discard {
				line := strings.TrimSuffix(string(p.line), "\r")
				if keyword, found := credentialKeyword(line); found {
					emitter.emit("credential", source, destination,
						"heuristic: credential-like keyword "+strconv.Quote(keyword)+": "+line, true)
				}
			}
			p.line = nil
			p.discard = false
			data = data[index+1:]
		} else {
			return
		}
	}
}

func emitDatagramCredentials(data []byte, source, destination string, emitter *eventEmitter) {
	for _, rawLine := range bytes.Split(data, []byte{'\n'}) {
		line := strings.TrimSuffix(string(rawLine), "\r")
		if keyword, found := credentialKeyword(line); found {
			emitter.emit("credential", source, destination,
				"heuristic: credential-like keyword "+strconv.Quote(keyword)+": "+line, true)
		}
	}
}

func credentialKeyword(text string) (string, bool) {
	lower := strings.ToLower(text)
	for _, keyword := range credentialKeywords {
		if strings.Contains(lower, keyword) {
			return keyword, true
		}
	}
	return "", false
}
