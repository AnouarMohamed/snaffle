// Package protocol implements the versioned Snaffle collector wire protocol.
//
// A Codec applies optional repeating-key XOR obfuscation to payloads only. XOR
// obfuscation is not encryption and provides neither confidentiality nor
// authentication; use a secure transport such as TLS where those are required.
package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the only wire-protocol version supported by this package.
	Version = 1

	// PrefixSize is the combined size of the total-length and header-length
	// fields at the start of every wire message.
	PrefixSize = 6
	// MaxHeaderSize is the largest JSON header, in bytes. The two-byte header
	// length field imposes the same limit.
	MaxHeaderSize = 1<<16 - 1
	// MaxMessageSize is the largest total length, including the six-byte prefix.
	MaxMessageSize = 8 << 20
	// MaxPayloadSize is the absolute payload limit. The total-length limit and
	// the non-empty JSON header usually impose a smaller per-message limit.
	MaxPayloadSize = MaxMessageSize - PrefixSize
)

// MessageType identifies the purpose of a message.
type MessageType string

const (
	TypeHello     MessageType = "HELLO"
	TypeFrame     MessageType = "FRAME"
	TypeHeartbeat MessageType = "HEARTBEAT"
	TypeError     MessageType = "ERROR"
	TypeClose     MessageType = "CLOSE"
)

var (
	// ErrInvalidMessage identifies malformed JSON and invalid message fields.
	ErrInvalidMessage = errors.New("protocol: invalid message")
	// ErrInvalidLength identifies inconsistent or structurally impossible lengths.
	ErrInvalidLength = errors.New("protocol: invalid length")
	// ErrLimitExceeded identifies a header, payload, or total length over its limit.
	ErrLimitExceeded = errors.New("protocol: size limit exceeded")
	// ErrUnsupportedVersion identifies a version other than Version.
	ErrUnsupportedVersion = errors.New("protocol: unsupported version")
	// ErrUnknownType identifies an unrecognized message type.
	ErrUnknownType = errors.New("protocol: unknown message type")
)

// ProtocolError adds an operation and, where applicable, a field name to an
// error. Errors returned by Codec support errors.Is and errors.As, including
// for underlying network errors, io.EOF, and io.ErrUnexpectedEOF.
type ProtocolError struct {
	Op    string
	Field string
	Err   error
}

func (e *ProtocolError) Error() string {
	if e == nil {
		return "<nil>"
	}
	where := "protocol"
	if e.Op != "" {
		where += " " + e.Op
	}
	if e.Field != "" {
		where += " " + e.Field
	}
	if e.Err == nil {
		return where
	}
	return where + ": " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *ProtocolError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Hello contains collector session metadata. HELLO messages have no payload.
type Hello struct {
	Host     string `json:"host"`
	Iface    string `json:"iface"`
	LinkType uint32 `json:"link_type"`
}

// Frame contains captured-frame metadata. UnixNano is the capture timestamp in
// Unix nanoseconds; OrigLen is the frame's original length on the wire.
type Frame struct {
	UnixNano int64 `json:"unix_nano"`
	OrigLen  int64 `json:"orig_len"`
}

// Error contains a machine-readable code and a human-readable message. ERROR
// messages have no payload.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Message is the in-memory representation of a wire message. Version must be
// Version and Sequence must be greater than zero. Exactly one of Hello, Frame,
// or Error is set for HELLO, FRAME, or ERROR respectively. Payload is used only
// by FRAME; it is never part of the JSON header.
type Message struct {
	Version  int
	Type     MessageType
	Sequence uint64

	Hello *Hello
	Frame *Frame
	Error *Error

	Payload []byte
}

// Codec reads and writes messages on a stream. A Codec has no package-global
// state. Its XOR key is copied by New and is restarted at offset zero for every
// payload. A Codec is not safe for concurrent use of the same direction.
type Codec struct {
	r      io.Reader
	w      io.Writer
	xorKey []byte
}

// New constructs a Codec. Either r or w may be nil when only the other
// direction is needed. A nil or empty xorKey disables payload obfuscation.
func New(r io.Reader, w io.Writer, xorKey []byte) *Codec {
	return &Codec{r: r, w: w, xorKey: bytes.Clone(xorKey)}
}

// WriteMessage validates and writes one complete message. It handles short
// writes and never modifies msg or its payload. If obfuscation is enabled, only
// a private copy of the payload is transformed.
func (c *Codec) WriteMessage(msg *Message) error {
	if c == nil || c.w == nil {
		return protocolError("write", "", errors.New("protocol: nil writer"))
	}
	if msg == nil {
		return invalidMessage("write", "message", "must not be nil")
	}
	if len(msg.Payload) > MaxPayloadSize {
		return protocolError("write", "payload", fmt.Errorf("%w: %d bytes exceeds %d", ErrLimitExceeded, len(msg.Payload), MaxPayloadSize))
	}
	if !metadataFitsHeaderBudget(msg) {
		return protocolError("write", "header", fmt.Errorf("%w: metadata exceeds %d bytes", ErrLimitExceeded, MaxHeaderSize))
	}
	if err := validateMessage(msg, int64(len(msg.Payload)), "write"); err != nil {
		return err
	}

	wire := wireMessage{
		Version:  msg.Version,
		Type:     msg.Type,
		Sequence: msg.Sequence,
		Hello:    msg.Hello,
		Frame:    msg.Frame,
		Error:    msg.Error,
	}
	header, err := json.Marshal(wire)
	if err != nil {
		return protocolError("write", "header", fmt.Errorf("%w: %v", ErrInvalidMessage, err))
	}
	if len(header) == 0 || len(header) > MaxHeaderSize {
		return protocolError("write", "header", fmt.Errorf("%w: encoded header is %d bytes (maximum %d)", ErrLimitExceeded, len(header), MaxHeaderSize))
	}
	total := int64(PrefixSize) + int64(len(header)) + int64(len(msg.Payload))
	if total > MaxMessageSize {
		return protocolError("write", "total_length", fmt.Errorf("%w: %d bytes exceeds %d", ErrLimitExceeded, total, MaxMessageSize))
	}

	var prefix [PrefixSize]byte
	binary.BigEndian.PutUint32(prefix[0:4], uint32(total))
	binary.BigEndian.PutUint16(prefix[4:6], uint16(len(header)))
	if err := c.writePart(prefix[:]); err != nil {
		return err
	}
	if err := c.writePart(header); err != nil {
		return err
	}

	payload := msg.Payload
	if len(c.xorKey) != 0 && len(payload) != 0 {
		payload = bytes.Clone(payload)
		xorPayload(payload, c.xorKey)
	}
	if err := c.writePart(payload); err != nil {
		return err
	}
	return nil
}

// ReadMessage reads, validates, and returns one complete message. At a message
// boundary, EOF is returned as io.EOF. EOF after any part of a message has been
// read is returned as io.ErrUnexpectedEOF. After a framing or validation error,
// the stream must generally be closed rather than reused: ReadMessage does not
// attempt to find the next message boundary.
func (c *Codec) ReadMessage() (*Message, error) {
	if c == nil || c.r == nil {
		return nil, protocolError("read", "", errors.New("protocol: nil reader"))
	}

	var prefix [PrefixSize]byte
	n, err := readFull(c.r, prefix[0:4])
	if err != nil {
		return nil, protocolError("read", "total_length", err)
	}
	if n != 4 { // readFull only returns a short count with an error.
		return nil, protocolError("read", "total_length", io.ErrUnexpectedEOF)
	}
	total := binary.BigEndian.Uint32(prefix[0:4])
	if total < PrefixSize {
		return nil, protocolError("read", "total_length", fmt.Errorf("%w: %d is smaller than %d", ErrInvalidLength, total, PrefixSize))
	}
	if total > MaxMessageSize {
		return nil, protocolError("read", "total_length", fmt.Errorf("%w: %d bytes exceeds %d", ErrLimitExceeded, total, MaxMessageSize))
	}

	if _, err := readFull(c.r, prefix[4:6]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, protocolError("read", "header_length", err)
	}
	headerLen := int(binary.BigEndian.Uint16(prefix[4:6]))
	bodyLen := int(total) - PrefixSize
	if headerLen == 0 {
		return nil, protocolError("read", "header_length", fmt.Errorf("%w: JSON header is empty", ErrInvalidLength))
	}
	if headerLen > MaxHeaderSize {
		return nil, protocolError("read", "header_length", fmt.Errorf("%w: %d bytes exceeds %d", ErrLimitExceeded, headerLen, MaxHeaderSize))
	}
	if headerLen > bodyLen {
		return nil, protocolError("read", "header_length", fmt.Errorf("%w: header length %d exceeds body length %d", ErrInvalidLength, headerLen, bodyLen))
	}
	payloadLen := bodyLen - headerLen
	if payloadLen > MaxPayloadSize {
		return nil, protocolError("read", "payload", fmt.Errorf("%w: %d bytes exceeds %d", ErrLimitExceeded, payloadLen, MaxPayloadSize))
	}

	header := make([]byte, headerLen)
	if _, err := readFull(c.r, header); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, protocolError("read", "header", err)
	}
	msg, err := decodeHeader(header, int64(payloadLen))
	if err != nil {
		return nil, err
	}

	if payloadLen != 0 {
		msg.Payload = make([]byte, payloadLen)
		if _, err := readFull(c.r, msg.Payload); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, protocolError("read", "payload", err)
		}
		if len(c.xorKey) != 0 {
			xorPayload(msg.Payload, c.xorKey)
		}
	}
	return msg, nil
}

type wireMessage struct {
	Version  int         `json:"version"`
	Type     MessageType `json:"type"`
	Sequence uint64      `json:"sequence"`
	Hello    *Hello      `json:"hello,omitempty"`
	Frame    *Frame      `json:"frame,omitempty"`
	Error    *Error      `json:"error,omitempty"`
}

func validateMessage(msg *Message, payloadLen int64, op string) error {
	if msg.Version != Version {
		return protocolError(op, "version", fmt.Errorf("%w: got %d, want %d", ErrUnsupportedVersion, msg.Version, Version))
	}
	if msg.Sequence == 0 {
		return invalidMessage(op, "sequence", "must be greater than zero")
	}

	switch msg.Type {
	case TypeHello:
		if msg.Hello == nil {
			return invalidMessage(op, "hello", "is required for HELLO")
		}
		if msg.Frame != nil || msg.Error != nil {
			return invalidMessage(op, "message", "HELLO permits only hello metadata")
		}
		if msg.Hello.Host == "" {
			return invalidMessage(op, "hello.host", "must not be empty")
		}
		if msg.Hello.Iface == "" {
			return invalidMessage(op, "hello.iface", "must not be empty")
		}
		if payloadLen != 0 {
			return invalidMessage(op, "payload", "HELLO must have an empty payload")
		}
	case TypeFrame:
		if msg.Frame == nil {
			return invalidMessage(op, "frame", "is required for FRAME")
		}
		if msg.Hello != nil || msg.Error != nil {
			return invalidMessage(op, "message", "FRAME permits only frame metadata")
		}
		if msg.Frame.OrigLen < 0 {
			return invalidMessage(op, "frame.orig_len", "must not be negative")
		}
		if msg.Frame.OrigLen < payloadLen {
			return invalidMessage(op, "frame.orig_len", fmt.Sprintf("%d is smaller than payload length %d", msg.Frame.OrigLen, payloadLen))
		}
	case TypeHeartbeat, TypeClose:
		if msg.Hello != nil || msg.Frame != nil || msg.Error != nil {
			return invalidMessage(op, "message", fmt.Sprintf("%s does not permit typed metadata", msg.Type))
		}
		if payloadLen != 0 {
			return invalidMessage(op, "payload", fmt.Sprintf("%s must have an empty payload", msg.Type))
		}
	case TypeError:
		if msg.Error == nil {
			return invalidMessage(op, "error", "is required for ERROR")
		}
		if msg.Hello != nil || msg.Frame != nil {
			return invalidMessage(op, "message", "ERROR permits only error metadata")
		}
		if msg.Error.Code == "" {
			return invalidMessage(op, "error.code", "must not be empty")
		}
		if msg.Error.Message == "" {
			return invalidMessage(op, "error.message", "must not be empty")
		}
		if payloadLen != 0 {
			return invalidMessage(op, "payload", "ERROR must have an empty payload")
		}
	default:
		return protocolError(op, "type", fmt.Errorf("%w: %q", ErrUnknownType, msg.Type))
	}
	return nil
}

func metadataFitsHeaderBudget(msg *Message) bool {
	budget := MaxHeaderSize
	var values []string
	if msg.Hello != nil {
		values = append(values, msg.Hello.Host, msg.Hello.Iface)
	}
	if msg.Error != nil {
		values = append(values, msg.Error.Code, msg.Error.Message)
	}
	for _, value := range values {
		if len(value) > budget {
			return false
		}
		budget -= len(value)
	}
	return true
}

func (c *Codec) writePart(buf []byte) error {
	for len(buf) != 0 {
		n, err := c.w.Write(buf)
		if n < 0 || n > len(buf) {
			return protocolError("write", "", fmt.Errorf("invalid write count %d for %d-byte buffer", n, len(buf)))
		}
		buf = buf[n:]
		if err != nil {
			return protocolError("write", "", err)
		}
		if n == 0 {
			return protocolError("write", "", io.ErrShortWrite)
		}
	}
	return nil
}

func readFull(r io.Reader, buf []byte) (int, error) {
	read := 0
	for read < len(buf) {
		n, err := r.Read(buf[read:])
		if n < 0 || n > len(buf)-read {
			return read, fmt.Errorf("invalid read count %d for %d-byte buffer", n, len(buf)-read)
		}
		read += n
		if read == len(buf) {
			return read, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if read == 0 {
					return read, io.EOF
				}
				return read, io.ErrUnexpectedEOF
			}
			return read, err
		}
		if n == 0 {
			return read, io.ErrNoProgress
		}
	}
	return read, nil
}

func xorPayload(payload, key []byte) {
	for i := range payload {
		payload[i] ^= key[i%len(key)]
	}
}

func protocolError(op, field string, err error) *ProtocolError {
	return &ProtocolError{Op: op, Field: field, Err: err}
}

func invalidMessage(op, field, detail string) *ProtocolError {
	return protocolError(op, field, fmt.Errorf("%w: %s", ErrInvalidMessage, detail))
}
