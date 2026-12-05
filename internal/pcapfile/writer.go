// Package pcapfile creates non-destructive, size-bounded PCAP capture files.
package pcapfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

var ErrCaptureLimit = errors.New("pcap capture size limit reached")

// Writer owns one PCAP session file.
type Writer struct {
	file   *os.File
	writer *pcapgo.Writer
	path   string
	count  *countingWriter
	closed bool
}

type countingWriter struct {
	writer io.Writer
	used   int64
	limit  int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	if w.limit > 0 && int64(len(p)) > w.limit-w.used {
		return 0, ErrCaptureLimit
	}
	n, err := w.writer.Write(p)
	w.used += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// CreateLocal creates the requested path exclusively. If it already exists,
// a timestamped session-specific sibling is created instead of truncating it.
func CreateLocal(requested string, snaplen uint32, linkType layers.LinkType, maxBytes int64) (*Writer, error) {
	return createLocalAt(requested, time.Now(), snaplen, linkType, maxBytes)
}

func createLocalAt(requested string, now time.Time, snaplen uint32, linkType layers.LinkType, maxBytes int64) (*Writer, error) {
	if requested == "" {
		return nil, errors.New("empty pcap path")
	}
	file, path, err := openSessionFile(requested, now)
	if err != nil {
		return nil, err
	}
	writer, err := newWriter(file, path, snaplen, linkType, maxBytes)
	if err != nil {
		file.Close()
		return nil, err
	}
	return writer, nil
}

// CreateCollector creates one collision-resistant PCAP per collector session.
func CreateCollector(outDir, host, remote string, snaplen uint32, linkType layers.LinkType, maxBytes int64) (*Writer, error) {
	return createCollectorAt(outDir, host, remote, time.Now(), snaplen, linkType, maxBytes)
}

func createCollectorAt(outDir, host, remote string, now time.Time, snaplen uint32, linkType layers.LinkType, maxBytes int64) (*Writer, error) {
	if outDir == "" {
		return nil, errors.New("empty collector output directory")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("create collector output directory: %w", err)
	}
	stamp := now.UTC().Format("20060102T150405.000000000Z")
	base := filepath.Join(outDir, fmt.Sprintf("%s-%s-%s.pcap", Sanitize(host), Sanitize(remote), stamp))
	file, path, err := openNumberedFile(base)
	if err != nil {
		return nil, err
	}
	writer, err := newWriter(file, path, snaplen, linkType, maxBytes)
	if err != nil {
		file.Close()
		return nil, err
	}
	return writer, nil
}

func newWriter(file *os.File, path string, snaplen uint32, linkType layers.LinkType, maxBytes int64) (*Writer, error) {
	if maxBytes < 0 {
		return nil, errors.New("pcap size limit cannot be negative")
	}
	count := &countingWriter{writer: file, limit: maxBytes}
	writer := pcapgo.NewWriterNanos(count)
	if err := writer.WriteFileHeader(snaplen, linkType); err != nil {
		return nil, fmt.Errorf("write pcap header: %w", err)
	}
	return &Writer{file: file, writer: writer, path: path, count: count}, nil
}

func openSessionFile(requested string, now time.Time) (*os.File, string, error) {
	file, err := os.OpenFile(requested, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return file, requested, nil
	}
	if !os.IsExist(err) {
		return nil, "", err
	}
	ext := filepath.Ext(requested)
	stem := strings.TrimSuffix(requested, ext)
	stamp := now.UTC().Format("20060102T150405.000000000Z")
	return openNumberedFile(stem + "-" + stamp + ext)
}

func openNumberedFile(base string) (*os.File, string, error) {
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for sequence := 0; ; sequence++ {
		candidate := base
		if sequence > 0 {
			candidate = fmt.Sprintf("%s-%d%s", stem, sequence, ext)
		}
		file, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return file, candidate, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
}

// NewCaptureInfo normalizes capture metadata without losing a valid original
// wire length that is larger than a truncated captured payload.
func NewCaptureInfo(ts time.Time, captured int, original int64) gopacket.CaptureInfo {
	if captured < 0 {
		captured = 0
	}
	originalLength := captured
	if original >= int64(captured) && original > 0 && original <= int64(^uint32(0)) && int64(int(original)) == original {
		originalLength = int(original)
	}
	return gopacket.CaptureInfo{Timestamp: ts, CaptureLength: captured, Length: originalLength}
}

func (w *Writer) WritePacket(ci gopacket.CaptureInfo, data []byte) error {
	if w.closed {
		return os.ErrClosed
	}
	if w.count.limit > 0 && int64(16+len(data)) > w.count.limit-w.count.used {
		return ErrCaptureLimit
	}
	ci = NewCaptureInfo(ci.Timestamp, len(data), int64(ci.Length))
	if ci.Timestamp.IsZero() {
		ci.Timestamp = time.Now()
	}
	seconds := ci.Timestamp.Unix()
	if seconds < 0 || seconds > int64(^uint32(0)) {
		return fmt.Errorf("PCAP timestamp seconds %d are outside the uint32 wire range", seconds)
	}
	if err := w.writer.WritePacket(ci, data); err != nil {
		return fmt.Errorf("write pcap packet: %w", err)
	}
	return nil
}

func (w *Writer) Path() string { return w.path }
func (w *Writer) Bytes() int64 { return w.count.used }

func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if err := w.file.Close(); err != nil {
		return fmt.Errorf("close pcap %s: %w", w.path, err)
	}
	return nil
}

func Sanitize(value string) string {
	value = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, value)
	if value == "" {
		return "unknown"
	}
	return value
}
