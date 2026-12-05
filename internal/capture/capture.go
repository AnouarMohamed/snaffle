// Package capture owns libpcap interface selection and frame acquisition.
package capture

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
)

const (
	DefaultSnapLen = int32(65535)
	MaxSnapLen     = int32(8 << 20)
	readTimeout    = 500 * time.Millisecond
)

var ErrReadTimeout = errors.New("capture read timeout")

// Frame contains one captured frame. Data is valid until the next call to Next.
type Frame struct {
	Data        []byte
	CaptureInfo gopacket.CaptureInfo
}

// Capture is an open libpcap capture handle.
type Capture struct {
	handle *pcap.Handle
	iface  string
}

// Options controls live capture.
type Options struct {
	Interface string
	Filter    string
	SnapLen   int32
	Promisc   bool
}

// Open selects an interface if necessary, opens libpcap, and applies the BPF.
func Open(options Options) (*Capture, error) {
	if options.SnapLen == 0 {
		options.SnapLen = DefaultSnapLen
	}
	if options.SnapLen < 1 || options.SnapLen > MaxSnapLen {
		return nil, fmt.Errorf("snaplen must be between 1 and %d bytes", MaxSnapLen)
	}
	iface := options.Interface
	if iface == "" {
		var err error
		iface, err = PickInterface()
		if err != nil {
			return nil, err
		}
	}

	handle, err := pcap.OpenLive(iface, options.SnapLen, options.Promisc, readTimeout)
	if err != nil {
		return nil, fmt.Errorf("open capture on %s: %w", iface, err)
	}
	if options.Filter != "" {
		if err := handle.SetBPFFilter(options.Filter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("apply BPF filter: %w", err)
		}
	}
	return &Capture{handle: handle, iface: iface}, nil
}

func (c *Capture) Interface() string { return c.iface }

func (c *Capture) LinkType() layers.LinkType { return c.handle.LinkType() }

// Next reads one frame. ErrReadTimeout is expected periodically and lets the
// caller service cancellation and heartbeats without closing libpcap.
func (c *Capture) Next() (Frame, error) {
	data, ci, err := c.handle.ReadPacketData()
	if errors.Is(err, pcap.NextErrorTimeoutExpired) {
		return Frame{}, ErrReadTimeout
	}
	if err != nil {
		return Frame{}, fmt.Errorf("read capture: %w", err)
	}
	if len(data) == 0 {
		return Frame{}, nil
	}
	if ci.Timestamp.IsZero() {
		ci.Timestamp = time.Now()
	}
	if ci.CaptureLength != len(data) {
		ci.CaptureLength = len(data)
	}
	if ci.Length < len(data) {
		ci.Length = len(data)
	}
	return Frame{Data: data, CaptureInfo: ci}, nil
}

func (c *Capture) Close() { c.handle.Close() }

// PickInterface returns the first non-loopback IPv4 capture device. The Linux
// "any" pseudo-interface is deliberately excluded; callers may still request
// it explicitly for capture-only use.
func PickInterface() (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("list capture interfaces: %w", err)
	}
	return ChooseInterface(devices)
}

func ChooseInterface(devices []pcap.Interface) (string, error) {
	for _, device := range devices {
		if device.Name == "" || device.Name == "any" || device.Name == "lo" {
			continue
		}
		for _, address := range device.Addresses {
			ip := address.IP
			if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			return device.Name, nil
		}
	}
	return "", errors.New("no usable non-loopback IPv4 interface found; pass -i")
}

// ExcludeCollector adds collector addresses to a BPF to prevent a capture and
// exfiltration feedback loop. Both IPv4 and IPv6 addresses are excluded.
func ExcludeCollector(filter, collector string, lookup func(string) ([]net.IP, error)) (string, error) {
	if collector == "" {
		return filter, nil
	}
	if lookup == nil {
		lookup = net.LookupIP
	}
	host, _, err := net.SplitHostPort(collector)
	if err != nil {
		return "", fmt.Errorf("parse collector address %q: %w", collector, err)
	}
	ips, err := lookup(host)
	if err != nil {
		return "", fmt.Errorf("resolve collector %q: %w", host, err)
	}
	seen := make(map[string]struct{}, len(ips))
	exclusions := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		text := ip.String()
		if _, ok := seen[text]; ok {
			continue
		}
		seen[text] = struct{}{}
		exclusions = append(exclusions, "not host "+text)
	}
	if len(exclusions) == 0 {
		return "", fmt.Errorf("collector %q resolved to no usable addresses", host)
	}
	exclusion := "(" + strings.Join(exclusions, " and ") + ")"
	if strings.TrimSpace(filter) == "" {
		return exclusion, nil
	}
	return "(" + filter + ") and " + exclusion, nil
}
