// selftest sends one synthetic HTTP frame through the collector protocol.
// It needs no root privileges or live capture interface.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"snaffle/internal/protocol"
	"snaffle/internal/transport"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "selftest:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("selftest", flag.ContinueOnError)
	address := flags.String("a", "127.0.0.1:4444", "collector host:port")
	key := flags.String("k", "", "XOR payload-obfuscation key (must match collector)")
	useTLS := flags.Bool("tls", false, "use TLS with system trust roots")
	caFile := flags.String("tls-ca", "", "CA certificate used to authenticate collector")
	serverName := flags.String("tls-server-name", "", "TLS server name (default: collector host)")
	certFile := flags.String("tls-cert", "", "client certificate for mutual TLS")
	keyFile := flags.String("tls-key", "", "client private key for mutual TLS")
	insecure := flags.Bool("tls-insecure", false, "disable TLS certificate verification (disposable labs only)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		return fmt.Errorf("invalid collector address: %w", err)
	}
	var tlsConfig *tls.Config
	if *useTLS || *caFile != "" || *certFile != "" || *keyFile != "" || *insecure {
		name := *serverName
		if name == "" {
			name = host
		}
		tlsConfig, err = transport.ClientConfig(*caFile, name, *certFile, *keyFile, *insecure)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := transport.DialContext(ctx, *address, tlsConfig, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	codec := protocol.New(conn, conn, []byte(*key))
	if err := codec.WriteMessage(&protocol.Message{Version: protocol.Version, Type: protocol.TypeHello, Sequence: 1,
		Hello: &protocol.Hello{Host: "selftest", Iface: "synthetic0", LinkType: uint32(layers.LinkTypeEthernet)}}); err != nil {
		return fmt.Errorf("send HELLO: %w", err)
	}
	frame, err := syntheticFrame()
	if err != nil {
		return err
	}
	if err := codec.WriteMessage(&protocol.Message{Version: protocol.Version, Type: protocol.TypeFrame, Sequence: 2,
		Frame: &protocol.Frame{UnixNano: time.Now().UnixNano(), OrigLen: int64(len(frame))}, Payload: frame}); err != nil {
		return fmt.Errorf("send FRAME: %w", err)
	}
	if err := codec.WriteMessage(&protocol.Message{Version: protocol.Version, Type: protocol.TypeClose, Sequence: 3}); err != nil {
		return fmt.Errorf("send CLOSE: %w", err)
	}
	response, err := codec.ReadMessage()
	if err != nil {
		return fmt.Errorf("read collector response: %w", err)
	}
	if response.Type == protocol.TypeError {
		return fmt.Errorf("collector %s: %s", response.Error.Code, response.Error.Message)
	}
	if response.Type != protocol.TypeClose {
		return fmt.Errorf("collector returned %s, want CLOSE", response.Type)
	}
	fmt.Println("[+] HELLO + one HTTP FRAME accepted by", *address)
	return nil
}

func syntheticFrame() ([]byte, error) {
	ethernet := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		DstMAC:       net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.IP{10, 0, 0, 10}, DstIP: net.IP{10, 0, 0, 20}}
	tcp := &layers.TCP{SrcPort: 44444, DstPort: 80, Seq: 1, Window: 65535, PSH: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}
	payload := []byte("POST /login HTTP/1.1\r\nHost: victim.lab\r\n" +
		"Cookie: session=lab-session-00010203\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n" +
		"\r\nuser=admin&password=hunter2")
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
		ethernet, ip, tcp, gopacket.Payload(payload)); err != nil {
		return nil, fmt.Errorf("serialize synthetic frame: %w", err)
	}
	return buffer.Bytes(), nil
}
