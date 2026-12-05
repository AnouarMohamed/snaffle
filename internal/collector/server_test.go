package collector

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"snaffle/internal/inspect"
	"snaffle/internal/protocol"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

type testServer struct {
	address string
	dir     string
	logs    *bytes.Buffer
	cancel  context.CancelFunc
	done    chan error
}

func startTestServer(t *testing.T, configure func(*Config)) *testServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	config := Config{OutputDir: t.TempDir(), Logger: log.New(logs, "", 0), ReadTimeout: time.Second, WriteTimeout: time.Second}
	if configure != nil {
		configure(&config)
	}
	server, err := New(config, nil)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	ts := &testServer{address: listener.Addr().String(), dir: config.OutputDir, logs: logs, cancel: cancel, done: done}
	t.Cleanup(func() {
		cancel()
		if ts.done == nil {
			return
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve() error = %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("collector did not shut down")
		}
	})
	return ts
}

func (s *testServer) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", s.address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func writeClient(t *testing.T, conn net.Conn, msg *protocol.Message) {
	t.Helper()
	if err := protocol.New(nil, conn, nil).WriteMessage(msg); err != nil {
		t.Fatal(err)
	}
}

func hello(sequence uint64) *protocol.Message {
	return &protocol.Message{Version: protocol.Version, Type: protocol.TypeHello, Sequence: sequence,
		Hello: &protocol.Hello{Host: "client", Iface: "test0", LinkType: uint32(layers.LinkTypeEthernet)}}
}

func frameMessage(t *testing.T) *protocol.Message {
	t.Helper()
	payload := []byte("POST /login HTTP/1.1\r\nHost: test\r\nContent-Length: 16\r\n\r\npassword=hunter2")
	return tcpPayloadMessage(t, payload, 80)
}

func tcpPayloadMessage(t *testing.T, payload []byte, destinationPort uint16) *protocol.Message {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: layers.TCPPort(destinationPort), Seq: 1, ACK: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return &protocol.Message{Version: protocol.Version, Type: protocol.TypeFrame, Sequence: 2,
		Frame: &protocol.Frame{UnixNano: time.Unix(123, 456).UnixNano(), OrigLen: int64(len(buffer.Bytes()) + 100)}, Payload: buffer.Bytes()}
}

func TestCollectorSessionAndPCAP(t *testing.T) {
	server := startTestServer(t, nil)
	conn := server.dial(t)
	writeClient(t, conn, hello(1))
	writeClient(t, conn, frameMessage(t))
	writeClient(t, conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeHeartbeat, Sequence: 3})
	writeClient(t, conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 4})
	response, err := protocol.New(conn, nil, nil).ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if response.Type != protocol.TypeClose {
		t.Fatalf("response = %s, want CLOSE", response.Type)
	}
	conn.Close()
	server.cancel()
	if err := <-server.done; err != nil {
		t.Fatal(err)
	}
	server.done = nil

	files, err := filepath.Glob(filepath.Join(server.dir, "*.pcap"))
	if err != nil || len(files) != 1 {
		t.Fatalf("PCAP files = %v, %v", files, err)
	}
	file, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := pcapgo.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	payload, ci, err := reader.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if ci.Length != len(payload)+100 || ci.CaptureLength != len(payload) || ci.Timestamp.Nanosecond() != 456 {
		t.Fatalf("capture info = %+v, payload = %d", ci, len(payload))
	}
	logText := server.logs.String()
	if !strings.Contains(logText, "POST /login HTTP/1.1") || !strings.Contains(logText, "heuristic") {
		t.Fatalf("collector logs missing inspection events:\n%s", logText)
	}
}

func TestCollectorLogsTLSSessionID(t *testing.T) {
	server := startTestServer(t, nil)
	conn := server.dial(t)
	writeClient(t, conn, hello(1))

	sessionID := []byte{0, 1, 2, 3, 0xfe, 0xff}
	body := make([]byte, 34)
	copy(body, []byte{0x03, 0x03})
	body = append(body, byte(len(sessionID)))
	body = append(body, sessionID...)
	body = append(body, 0, 2, 0x13, 0x01, 1, 0) // cipher suites and compression
	handshake := []byte{1, 0, 0, byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{0x16, 0x03, 0x03, byte(len(handshake) >> 8), byte(len(handshake))}
	record = append(record, handshake...)
	writeClient(t, conn, tcpPayloadMessage(t, record, 443))
	writeClient(t, conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 3})
	if _, err := protocol.New(conn, nil, nil).ReadMessage(); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	server.cancel()
	if err := <-server.done; err != nil {
		t.Fatal(err)
	}
	server.done = nil
	if !strings.Contains(server.logs.String(), "ClientHello Session ID: 00010203feff") {
		t.Fatalf("collector did not log TLS session ID:\n%s", server.logs.String())
	}
}

func TestCollectorRejectsSequenceAndInitialType(t *testing.T) {
	t.Run("sequence", func(t *testing.T) {
		server := startTestServer(t, nil)
		conn := server.dial(t)
		defer conn.Close()
		writeClient(t, conn, hello(1))
		msg := frameMessage(t)
		msg.Sequence = 3
		writeClient(t, conn, msg)
		response, err := protocol.New(conn, nil, nil).ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if response.Type != protocol.TypeError || !strings.Contains(response.Error.Message, "expected 2") {
			t.Fatalf("response = %+v", response)
		}
	})
	t.Run("initial type", func(t *testing.T) {
		server := startTestServer(t, nil)
		conn := server.dial(t)
		defer conn.Close()
		writeClient(t, conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeHeartbeat, Sequence: 1})
		response, err := protocol.New(conn, nil, nil).ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if response.Type != protocol.TypeError || response.Error.Code != "BAD_HELLO" {
			t.Fatalf("response = %+v", response)
		}
	})
}

func TestCollectorConcurrentClients(t *testing.T) {
	server := startTestServer(t, func(config *Config) { config.MaxConnections = 4 })
	const clients = 8
	var wg sync.WaitGroup
	errorsCh := make(chan error, clients)
	baseFrame := frameMessage(t)
	for n := 0; n < clients; n++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", server.address, time.Second)
			if err != nil {
				errorsCh <- err
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			codec := protocol.New(conn, conn, nil)
			msg := hello(1)
			msg.Hello.Host = fmt.Sprintf("client-%d", n)
			if err := codec.WriteMessage(msg); err != nil {
				errorsCh <- err
				return
			}
			if err := codec.WriteMessage(baseFrame); err != nil {
				errorsCh <- err
				return
			}
			if err := codec.WriteMessage(&protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 3}); err != nil {
				errorsCh <- err
				return
			}
			response, err := codec.ReadMessage()
			if err != nil || response.Type != protocol.TypeClose {
				errorsCh <- fmt.Errorf("close response = %+v, %v", response, err)
			}
		}(n)
	}
	wg.Wait()
	close(errorsCh)
	for err := range errorsCh {
		t.Error(err)
	}
	server.cancel()
	if err := <-server.done; err != nil {
		t.Fatal(err)
	}
	server.done = nil
	files, err := filepath.Glob(filepath.Join(server.dir, "*.pcap"))
	if err != nil || len(files) != clients {
		t.Fatalf("got %d PCAP files, want %d (%v)", len(files), clients, err)
	}
}

func TestCollectorCaptureLimit(t *testing.T) {
	server := startTestServer(t, func(config *Config) { config.MaxCaptureBytes = 24 + 16 + 4 })
	conn := server.dial(t)
	defer conn.Close()
	writeClient(t, conn, hello(1))
	msg := frameMessage(t)
	msg.Sequence = 2
	msg.Payload = []byte{1, 2, 3, 4, 5}
	msg.Frame.OrigLen = 5
	writeClient(t, conn, msg)
	response, err := protocol.New(conn, nil, nil).ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if response.Type != protocol.TypeError || response.Error.Code != "PCAP_WRITE_FAILED" {
		t.Fatalf("response = %+v", response)
	}
}

func TestCollectorShutdownClosesIdleConnections(t *testing.T) {
	server := startTestServer(t, nil)
	conn := server.dial(t)
	defer conn.Close()
	writeClient(t, conn, hello(1))
	server.cancel()
	if err := <-server.done; err != nil {
		t.Fatal(err)
	}
	server.done = nil
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.New(conn, nil, nil).ReadMessage(); err == nil {
		t.Fatal("idle connection remained open after shutdown")
	}
}

func TestCollectorReadDeadline(t *testing.T) {
	server := startTestServer(t, func(config *Config) { config.ReadTimeout = 30 * time.Millisecond })
	conn := server.dial(t)
	defer conn.Close()
	writeClient(t, conn, hello(1))
	conn.SetReadDeadline(time.Now().Add(time.Second))
	response, err := protocol.New(conn, nil, nil).ReadMessage()
	if err != nil || response.Type != protocol.TypeError {
		t.Fatalf("timeout response = %+v, %v", response, err)
	}
	if _, err := protocol.New(conn, nil, nil).ReadMessage(); err == nil {
		t.Fatal("idle connection remained open after its timeout response")
	}
}

func TestCollectorTruncatedMessageDoesNotStopServer(t *testing.T) {
	server := startTestServer(t, nil)
	conn := server.dial(t)
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], 100)
	if _, err := conn.Write(prefix[:]); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	other := server.dial(t)
	defer other.Close()
	writeClient(t, other, hello(1))
	writeClient(t, other, &protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 2})
	response, err := protocol.New(other, nil, nil).ReadMessage()
	if err != nil || response.Type != protocol.TypeClose {
		t.Fatalf("server after truncated client = %+v, %v", response, err)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{OutputDir: t.TempDir(), MaxConnections: -1}, nil); err == nil {
		t.Fatal("accepted negative connections")
	}
	if _, err := New(Config{OutputDir: t.TempDir(), ReadTimeout: -time.Second}, nil); err == nil {
		t.Fatal("accepted negative timeout")
	}
	if _, err := New(Config{OutputDir: t.TempDir(), MaxCaptureBytes: 1}, nil); err == nil {
		t.Fatal("accepted tiny capture limit")
	}
}

func TestIsClosedNetworkError(t *testing.T) {
	if isClosedNetworkError(io.EOF) {
		t.Fatal("EOF is handled separately, not as a network reset")
	}
	if !isClosedNetworkError(net.ErrClosed) || isClosedNetworkError(errors.New("other")) {
		t.Fatal("unexpected closed-network classification")
	}
}

func TestInspectionOptionsArePassed(t *testing.T) {
	server := startTestServer(t, func(config *Config) {
		config.Inspection = inspect.Options{MaxEventsPerFrame: 1}
	})
	conn := server.dial(t)
	writeClient(t, conn, hello(1))
	writeClient(t, conn, frameMessage(t))
	writeClient(t, conn, &protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 3})
	if _, err := protocol.New(conn, nil, nil).ReadMessage(); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	server.cancel()
	<-server.done
	server.done = nil
	logText := server.logs.String()
	if got := strings.Count(logText, "[credential]"); got != 1 {
		t.Fatalf("inspection events = %d, want configured limit 1; logs:\n%s", got, logText)
	}
	if strings.Contains(logText, "[HTTP]") {
		t.Fatalf("configured event limit was exceeded; logs:\n%s", logText)
	}
}
