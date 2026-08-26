package collectors

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxim/netdoctor/internal/detection"
)

func TestDiagnosticCaptureFrameFilter(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"tcp443", testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 443), true},
		{"tcp53", testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 53), true},
		{"tcp22", testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 22), false},
		{"udp53", testEthernetIPv4("192.0.2.1", "198.51.100.1", 17, 50000, 53), true},
		{"udp443-quic", testEthernetIPv4("192.0.2.1", "198.51.100.1", 17, 50000, 443), true},
		{"udp51820-wireguard", testEthernetIPv4("192.0.2.1", "198.51.100.1", 17, 50000, 51820), true},
		{"icmp", testEthernetIPv4("192.0.2.1", "198.51.100.1", 1, 0, 0), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDiagnosticCaptureFrame(tc.pkt, diagnosticCapturePorts{tls: 443, http: 80, dns: 53, extraUDP: map[uint16]bool{51820: true}}); got != tc.want {
				t.Fatalf("filter=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestNativePCAPWriterIsReadableByAnalyzer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePCAPGlobalHeader(f); err != nil {
		t.Fatal(err)
	}
	frame := testEthernetIPv4TCPReset("203.0.113.1", "192.0.2.1", 443, 50000)
	if err := writePCAPPacket(f, time.Unix(1_700_000_000, 0), frame); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	analysis, err := detection.AnalyzePCAP(path)
	if err != nil {
		t.Fatal(err)
	}
	if analysis.PacketsParsed != 1 || analysis.ResetCount != 1 {
		t.Fatalf("analysis=%#v", analysis)
	}
}

func testEthernetIPv4(src, dst string, proto byte, srcPort, dstPort uint16) []byte {
	l4Len := 8
	if proto == 6 {
		l4Len = 20
	}
	if proto == 1 {
		l4Len = 8
	}
	b := make([]byte, 14+20+l4Len)
	binary.BigEndian.PutUint16(b[12:14], etherTypeIPv4)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+l4Len))
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	if proto == 6 || proto == 17 {
		binary.BigEndian.PutUint16(ip[20:22], srcPort)
		binary.BigEndian.PutUint16(ip[22:24], dstPort)
		if proto == 6 {
			ip[32] = 5 << 4
		}
	}
	return b
}

func testEthernetIPv4TCPReset(src, dst string, srcPort, dstPort uint16) []byte {
	b := testEthernetIPv4(src, dst, 6, srcPort, dstPort)
	ip := b[14:]
	ip[32] = 5 << 4
	ip[33] = 0x14 // RST|ACK
	return b
}

func TestDiagnosticCaptureFrameFilterCustomPorts(t *testing.T) {
	ports := diagnosticCapturePorts{tls: 18443, http: 18080, dns: 15353}
	if !isDiagnosticCaptureFrame(testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 18443), ports) {
		t.Fatal("custom TLS port must be captured")
	}
	if !isDiagnosticCaptureFrame(testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 18080), ports) {
		t.Fatal("custom HTTP port must be captured")
	}
	if !isDiagnosticCaptureFrame(testEthernetIPv4("192.0.2.1", "198.51.100.1", 17, 50000, 15353), ports) {
		t.Fatal("custom DNS UDP port must be captured")
	}
	if isDiagnosticCaptureFrame(testEthernetIPv4("192.0.2.1", "198.51.100.1", 6, 50000, 443), ports) {
		t.Fatal("standard TLS port must not be captured when manifest uses another port")
	}
}
