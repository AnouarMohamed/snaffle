package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var (
	commonHeaderFields = []string{"version", "type", "sequence"}
	helloFields        = []string{"host", "iface", "link_type"}
	frameFields        = []string{"unix_nano", "orig_len"}
	errorFields        = []string{"code", "message"}
)

func decodeHeader(data []byte, payloadLen int64) (*Message, error) {
	fields, err := decodeObject(data)
	if err != nil {
		return nil, invalidMessage("read", "header", err.Error())
	}
	allowed := append([]string{}, commonHeaderFields...)
	allowed = append(allowed, "hello", "frame", "error")
	if err := rejectUnknown(fields, allowed); err != nil {
		return nil, invalidMessage("read", "header", err.Error())
	}

	var msg Message
	if err := requiredScalar(fields, "version", &msg.Version); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "type", &msg.Type); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "sequence", &msg.Sequence); err != nil {
		return nil, err
	}

	var metadataField string
	switch msg.Type {
	case TypeHello:
		metadataField = "hello"
	case TypeFrame:
		metadataField = "frame"
	case TypeError:
		metadataField = "error"
	case TypeHeartbeat, TypeClose:
		metadataField = ""
	default:
		return nil, protocolError("read", "type", fmt.Errorf("%w: %q", ErrUnknownType, msg.Type))
	}
	for _, name := range []string{"hello", "frame", "error"} {
		if name == metadataField {
			continue
		}
		if _, present := fields[name]; present {
			return nil, invalidMessage("read", name, fmt.Sprintf("is not valid for %s", msg.Type))
		}
	}

	switch msg.Type {
	case TypeHello:
		raw, ok := fields["hello"]
		if !ok {
			return nil, invalidMessage("read", "hello", "is required for HELLO")
		}
		hello, err := decodeHello(raw)
		if err != nil {
			return nil, err
		}
		msg.Hello = hello
	case TypeFrame:
		raw, ok := fields["frame"]
		if !ok {
			return nil, invalidMessage("read", "frame", "is required for FRAME")
		}
		frame, err := decodeFrame(raw)
		if err != nil {
			return nil, err
		}
		msg.Frame = frame
	case TypeError:
		raw, ok := fields["error"]
		if !ok {
			return nil, invalidMessage("read", "error", "is required for ERROR")
		}
		errorInfo, err := decodeError(raw)
		if err != nil {
			return nil, err
		}
		msg.Error = errorInfo
	}

	if err := validateMessage(&msg, payloadLen, "read"); err != nil {
		return nil, err
	}
	return &msg, nil
}

func decodeHello(data []byte) (*Hello, error) {
	fields, err := nestedObject(data, "hello", helloFields)
	if err != nil {
		return nil, err
	}
	var hello Hello
	if err := requiredScalar(fields, "hello.host", &hello.Host); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "hello.iface", &hello.Iface); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "hello.link_type", &hello.LinkType); err != nil {
		return nil, err
	}
	return &hello, nil
}

func decodeFrame(data []byte) (*Frame, error) {
	fields, err := nestedObject(data, "frame", frameFields)
	if err != nil {
		return nil, err
	}
	var frame Frame
	if err := requiredScalar(fields, "frame.unix_nano", &frame.UnixNano); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "frame.orig_len", &frame.OrigLen); err != nil {
		return nil, err
	}
	return &frame, nil
}

func decodeError(data []byte) (*Error, error) {
	fields, err := nestedObject(data, "error", errorFields)
	if err != nil {
		return nil, err
	}
	var errorInfo Error
	if err := requiredScalar(fields, "error.code", &errorInfo.Code); err != nil {
		return nil, err
	}
	if err := requiredScalar(fields, "error.message", &errorInfo.Message); err != nil {
		return nil, err
	}
	return &errorInfo, nil
}

func nestedObject(data []byte, name string, allowed []string) (map[string]json.RawMessage, error) {
	fields, err := decodeObject(data)
	if err != nil {
		return nil, invalidMessage("read", name, err.Error())
	}
	if err := rejectUnknown(fields, allowed); err != nil {
		return nil, invalidMessage("read", name, err.Error())
	}
	return fields, nil
}

// decodeObject decodes exactly one JSON object. Unlike encoding/json's struct
// decoding, its key checks are case-sensitive and reject duplicate keys.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("JSON header is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON object: %w", err)
	}
	opening, ok := token.(json.Delim)
	if !ok || opening != '{' {
		return nil, errors.New("JSON value must be an object")
	}

	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON object key: %w", err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("JSON object key must be a string")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, fmt.Errorf("duplicate JSON field %q", key)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("invalid value for JSON field %q: %w", key, err)
		}
		fields[key] = value
	}
	token, err = decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated JSON object: %w", err)
	}
	closing, ok := token.(json.Delim)
	if !ok || closing != '}' {
		return nil, errors.New("JSON object is not properly closed")
	}

	var extra json.RawMessage
	err = decoder.Decode(&extra)
	if err == nil {
		return nil, errors.New("header must contain exactly one JSON value")
	}
	if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("invalid data after JSON object: %w", err)
	}
	return fields, nil
}

func rejectUnknown(fields map[string]json.RawMessage, allowed []string) error {
	known := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		known[name] = struct{}{}
	}
	for name := range fields {
		if _, ok := known[name]; !ok {
			return fmt.Errorf("unknown JSON field %q", name)
		}
	}
	return nil
}

func requiredScalar(fields map[string]json.RawMessage, name string, destination any) error {
	wireName := name
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		wireName = name[dot+1:]
	}
	raw, ok := fields[wireName]
	if !ok {
		return invalidMessage("read", name, "is required")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return invalidMessage("read", name, "must not be null")
	}
	if err := json.Unmarshal(raw, destination); err != nil {
		return invalidMessage("read", name, fmt.Sprintf("has invalid value: %v", err))
	}
	return nil
}
