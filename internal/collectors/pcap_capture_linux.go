package collectors

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pcapLinkTypeEthernet = 1
	etherTypeIPv4        = 0x0800
	etherTypeVLAN        = 0x8100
	etherTypeQinQ        = 0x88a8
)

// startPacketCapture records only packets relevant to netdoctor's active probes.
// AF_PACKET sees the whole interface, but non-diagnostic frames are discarded in memory
// and never written to disk. CAP_NET_RAW (normally sudo/root) is required.
func startPacketCapture(ifaceName, outPath string, tlsPort, httpPort, dnsPort int, extraUDPPorts []int) (func() error, string, error) {
	if ifaceName == "" {
		return nil, "", fmt.Errorf("--pcap-out requires --interface so the capture path is unambiguous")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, "", fmt.Errorf("capture interface %q: %w", ifaceName, err)
	}
	absPath, err := filepath.Abs(outPath)
	if err != nil {
		return nil, "", err
	}
	file, err := os.OpenFile(absPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("create pcap: %w", err)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons16(unix.ETH_P_ALL)))
	if err != nil {
		_ = file.Close()
		_ = os.Remove(absPath)
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, "", fmt.Errorf("open AF_PACKET capture socket: %w (run with CAP_NET_RAW/root, e.g. sudo)", err)
		}
		return nil, "", fmt.Errorf("open AF_PACKET capture socket: %w", err)
	}
	cleanupErr := func(e error) (func() error, string, error) {
		_ = unix.Close(fd)
		_ = file.Close()
		_ = os.Remove(absPath)
		return nil, "", e
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons16(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		return cleanupErr(fmt.Errorf("bind AF_PACKET to %s: %w", ifaceName, err))
	}
	// A short receive timeout lets the goroutine notice stop requests without relying on
	// close-vs-recv behavior, which differs across kernels.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000}); err != nil {
		return cleanupErr(fmt.Errorf("set capture receive timeout: %w", err))
	}
	if err := writePCAPGlobalHeader(file); err != nil {
		return cleanupErr(err)
	}

	stopCh := make(chan struct{})
	done := make(chan error, 1)
	ports := diagnosticCapturePorts{tls: uint16(tlsPort), http: uint16(httpPort), dns: uint16(dnsPort), extraUDP: make(map[uint16]bool)}
	for _, port := range extraUDPPorts {
		if port > 0 && port <= 65535 {
			ports.extraUDP[uint16(port)] = true
		}
	}
	go capturePackets(fd, file, ports, stopCh, done)

	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() {
			close(stopCh)
			captureErr := <-done
			closeErr := unix.Close(fd)
			fileErr := file.Close()
			switch {
			case captureErr != nil:
				stopErr = captureErr
			case closeErr != nil && !errors.Is(closeErr, unix.EBADF):
				stopErr = fmt.Errorf("close capture socket: %w", closeErr)
			case fileErr != nil:
				stopErr = fmt.Errorf("close pcap file: %w", fileErr)
			}
		})
		return stopErr
	}
	return stop, absPath, nil
}

func capturePackets(fd int, file *os.File, ports diagnosticCapturePorts, stop <-chan struct{}, done chan<- error) {
	buf := make([]byte, 65535)
	for {
		select {
		case <-stop:
			done <- nil
			return
		default:
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			done <- fmt.Errorf("capture recv: %w", err)
			return
		}
		if n <= 0 || !isDiagnosticCaptureFrame(buf[:n], ports) {
			continue
		}
		if err := writePCAPPacket(file, time.Now(), buf[:n]); err != nil {
			done <- err
			return
		}
	}
}

func writePCAPGlobalHeader(file *os.File) error {
	// Little-endian classic PCAP, Ethernet link type. AF_PACKET/SOCK_RAW on ordinary Linux
	// Ethernet/Wi-Fi/loopback interfaces exposes an Ethernet-style L2 header.
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], pcapLinkTypeEthernet)
	if _, err := file.Write(header); err != nil {
		return fmt.Errorf("write pcap global header: %w", err)
	}
	return nil
}

func writePCAPPacket(file *os.File, ts time.Time, frame []byte) error {
	header := make([]byte, 16)
	binary.LittleEndian.PutUint32(header[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(header[4:8], uint32(ts.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(header[8:12], uint32(len(frame)))
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(frame)))
	if _, err := file.Write(header); err != nil {
		return fmt.Errorf("write pcap packet header: %w", err)
	}
	if _, err := file.Write(frame); err != nil {
		return fmt.Errorf("write pcap packet: %w", err)
	}
	return nil
}

type diagnosticCapturePorts struct {
	tls      uint16
	http     uint16
	dns      uint16
	extraUDP map[uint16]bool
}

func (p diagnosticCapturePorts) tcp(port uint16) bool {
	return port == p.tls || port == p.http || port == p.dns
}
func (p diagnosticCapturePorts) udp(port uint16) bool {
	return port == p.dns || port == p.tls || p.extraUDP[port]
}

func isDiagnosticCaptureFrame(frame []byte, ports diagnosticCapturePorts) bool {
	if len(frame) < 14 {
		return false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	for etherType == etherTypeVLAN || etherType == etherTypeQinQ {
		if len(frame) < offset+4 {
			return false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	if etherType != etherTypeIPv4 || len(frame) < offset+20 {
		return false
	}
	ip := frame[offset:]
	if ip[0]>>4 != 4 {
		return false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl {
		return false
	}
	switch ip[9] {
	case 1: // ICMP used by reachability/TTL controls.
		return true
	case 6: // TCP 80/443 and DNS-over-TCP 53.
		if len(ip) < ihl+4 {
			return false
		}
		src, dst := binary.BigEndian.Uint16(ip[ihl:ihl+2]), binary.BigEndian.Uint16(ip[ihl+2:ihl+4])
		return ports.tcp(src) || ports.tcp(dst)
	case 17: // UDP DNS control and HTTP/3 QUIC on the configured TLS port.
		if len(ip) < ihl+4 {
			return false
		}
		src, dst := binary.BigEndian.Uint16(ip[ihl:ihl+2]), binary.BigEndian.Uint16(ip[ihl+2:ihl+4])
		return ports.udp(src) || ports.udp(dst)
	default:
		return false
	}
}

func htons16(v uint16) uint16 { return (v << 8) | (v >> 8) }
