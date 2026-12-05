// Package collector owns the Snaffle network server and capture-session lifecycle.
package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"snaffle/internal/inspect"
	"snaffle/internal/pcapfile"
	"snaffle/internal/protocol"

	"github.com/gopacket/gopacket/layers"
)

const (
	DefaultMaxConnections  = 64
	DefaultReadTimeout     = 2 * time.Minute
	DefaultWriteTimeout    = 15 * time.Second
	DefaultMaxCaptureBytes = int64(1 << 30) // 1 GiB per session
)

type Config struct {
	OutputDir       string
	MaxConnections  int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	MaxCaptureBytes int64
	Inspection      inspect.Options
	Logger          *log.Logger
}

type Server struct {
	config Config
	xorKey []byte

	sem    chan struct{}
	active map[net.Conn]struct{}
	mu     sync.Mutex
	wg     sync.WaitGroup
}

func New(config Config, xorKey []byte) (*Server, error) {
	if config.OutputDir == "" {
		config.OutputDir = "loot"
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = DefaultMaxConnections
	}
	if config.MaxConnections < 1 || config.MaxConnections > 100000 {
		return nil, errors.New("max connections must be between 1 and 100000")
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = DefaultReadTimeout
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = DefaultWriteTimeout
	}
	if config.ReadTimeout < 0 || config.WriteTimeout < 0 {
		return nil, errors.New("connection timeouts cannot be negative")
	}
	if config.MaxCaptureBytes == 0 {
		config.MaxCaptureBytes = DefaultMaxCaptureBytes
	}
	if config.MaxCaptureBytes < 24 {
		return nil, errors.New("max capture bytes must be at least the 24-byte PCAP header")
	}
	if config.Logger == nil {
		config.Logger = log.New(os.Stderr, "", log.LstdFlags)
	}
	if err := os.MkdirAll(config.OutputDir, 0o700); err != nil {
		return nil, fmt.Errorf("create collector output directory: %w", err)
	}
	return &Server{
		config: config, xorKey: append([]byte(nil), xorKey...),
		sem: make(chan struct{}, config.MaxConnections), active: make(map[net.Conn]struct{}),
	}, nil
}

// Serve accepts until ctx cancellation or a permanent listener error. Context
// cancellation closes the listener and active sessions and waits for handlers.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if listener == nil {
		return errors.New("nil collector listener")
	}
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			listener.Close()
			s.closeActive()
		case <-stop:
		}
	}()
	defer func() {
		close(stop)
		s.wg.Wait()
	}()

	var delay time.Duration
	for {
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		conn, err := listener.Accept()
		if err != nil {
			<-s.sem
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if isTemporary(err) {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay *= 2
				}
				if delay > time.Second {
					delay = time.Second
				}
				s.config.Logger.Printf("[-] accept: %v; retrying in %s", err, delay)
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
			return fmt.Errorf("accept collector connection: %w", err)
		}
		delay = 0
		if ctx.Err() != nil {
			<-s.sem
			conn.Close()
			return nil
		}
		s.mu.Lock()
		s.active[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer func() {
				s.mu.Lock()
				delete(s.active, conn)
				s.mu.Unlock()
			}()
			s.handle(conn)
		}()
	}
}

func isTemporary(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Temporary()
}

func (s *Server) closeActive() {
	s.mu.Lock()
	connections := make([]net.Conn, 0, len(s.active))
	for conn := range s.active {
		connections = append(connections, conn)
	}
	s.mu.Unlock()
	for _, conn := range connections {
		conn.Close()
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	codec := protocol.New(conn, conn, s.xorKey)
	expectedSequence := uint64(1)

	read := func() (*protocol.Message, error) {
		if s.config.ReadTimeout > 0 {
			if err := conn.SetReadDeadline(time.Now().Add(s.config.ReadTimeout)); err != nil {
				return nil, err
			}
		}
		msg, err := codec.ReadMessage()
		if err == nil && msg.Sequence != expectedSequence {
			return nil, fmt.Errorf("sequence %d: expected %d", msg.Sequence, expectedSequence)
		}
		return msg, err
	}
	advance := func() error {
		if expectedSequence == ^uint64(0) {
			return errors.New("sequence space exhausted")
		}
		expectedSequence++
		return nil
	}

	msg, err := read()
	if err != nil {
		if !errors.Is(err, io.EOF) && !isClosedNetworkError(err) {
			s.config.Logger.Printf("[-] %s: hello: %s", remote, shortError(err))
			s.sendError(conn, "BAD_HELLO", err)
		}
		return
	}
	if msg.Type != protocol.TypeHello || msg.Hello == nil {
		err = errors.New("first message must be HELLO")
		s.config.Logger.Printf("[-] %s: %v", remote, err)
		s.sendError(conn, "BAD_HELLO", err)
		return
	}
	if err := advance(); err != nil {
		s.sendError(conn, "SEQUENCE_ERROR", err)
		return
	}

	linkType := layers.LinkType(msg.Hello.LinkType)
	capture, err := pcapfile.CreateCollector(s.config.OutputDir, msg.Hello.Host, remote, protocol.MaxPayloadSize, linkType, s.config.MaxCaptureBytes)
	if err != nil {
		s.config.Logger.Printf("[-] %s: create PCAP: %v", remote, err)
		s.sendError(conn, "PCAP_CREATE_FAILED", err)
		return
	}
	defer func() {
		if err := capture.Close(); err != nil {
			s.config.Logger.Printf("[-] %s: %v", remote, err)
		}
	}()
	s.config.Logger.Printf("[+] capture %s up: host=%s iface=%s linktype=%d -> %s", remote, msg.Hello.Host, msg.Hello.Iface, msg.Hello.LinkType, capture.Path())
	inspector := inspect.New(s.config.Inspection)
	idleTimeout := s.config.Inspection.FlowIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 2 * time.Minute
	}
	expireInterval := idleTimeout / 2
	if expireInterval <= 0 {
		expireInterval = idleTimeout
	}
	if expireInterval > 30*time.Second {
		expireInterval = 30 * time.Second
	}
	lastExpiration := time.Now()

	for {
		msg, err = read()
		if err != nil {
			if errors.Is(err, io.EOF) || isClosedNetworkError(err) {
				s.config.Logger.Printf("[-] capture %s closed", remote)
			} else {
				s.config.Logger.Printf("[-] capture %s: %s", remote, shortError(err))
				s.sendError(conn, "PROTOCOL_ERROR", err)
			}
			return
		}
		if err := advance(); err != nil {
			s.sendError(conn, "SEQUENCE_ERROR", err)
			return
		}
		now := time.Now()
		if now.Sub(lastExpiration) >= expireInterval {
			inspector.Expire(now)
			lastExpiration = now
		}
		switch msg.Type {
		case protocol.TypeFrame:
			timestamp := now
			if msg.Frame.UnixNano != 0 {
				timestamp = time.Unix(0, msg.Frame.UnixNano)
			}
			ci := pcapfile.NewCaptureInfo(timestamp, len(msg.Payload), msg.Frame.OrigLen)
			if err := capture.WritePacket(ci, msg.Payload); err != nil {
				s.config.Logger.Printf("[-] %s: PCAP write: %v", remote, err)
				s.sendError(conn, "PCAP_WRITE_FAILED", err)
				return
			}
			for _, event := range inspector.Inspect(msg.Payload, linkType, now) {
				s.config.Logger.Printf("[%s] %s -> %s | %s", event.Protocol, event.Source, event.Destination, event.Message)
			}
		case protocol.TypeHeartbeat:
			// The successful read already refreshed the connection deadline.
		case protocol.TypeError:
			s.config.Logger.Printf("[-] %s: remote %s: %s", remote, msg.Error.Code, msg.Error.Message)
			return
		case protocol.TypeClose:
			if err := s.writeControl(conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 1}); err == nil {
				s.config.Logger.Printf("[+] capture %s closed cleanly", remote)
			}
			return
		default:
			err = fmt.Errorf("unexpected %s after HELLO", msg.Type)
			s.config.Logger.Printf("[-] %s: %v", remote, err)
			s.sendError(conn, "UNEXPECTED_MESSAGE", err)
			return
		}
	}
}

func (s *Server) sendError(conn net.Conn, code string, cause error) {
	message := shortError(cause)
	err := s.writeControl(conn, &protocol.Message{
		Version: protocol.Version, Type: protocol.TypeError, Sequence: 1,
		Error: &protocol.Error{Code: code, Message: message},
	})
	if err != nil && !isClosedNetworkError(err) {
		s.config.Logger.Printf("[-] send protocol error: %v", err)
	}
}

func (s *Server) writeControl(conn net.Conn, msg *protocol.Message) error {
	if s.config.WriteTimeout > 0 {
		if err := conn.SetWriteDeadline(time.Now().Add(s.config.WriteTimeout)); err != nil {
			return err
		}
	}
	return protocol.New(nil, conn, s.xorKey).WriteMessage(msg)
}

func shortError(err error) string {
	if err == nil {
		return "unknown error"
	}
	message := err.Error()
	const limit = 512
	if len(message) > limit {
		message = message[:limit] + "..."
	}
	return message
}

func isClosedNetworkError(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
