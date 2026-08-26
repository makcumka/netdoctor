package detection

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	"golang.org/x/sys/unix"
	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

const wireGuardProbeAttempts = 3

func (d *DPIDetector) WireGuardUDPPorts() []int {
	seen := make(map[int]bool)
	var ports []int
	for _, control := range d.WireGuardControls {
		if ep, err := netip.ParseAddrPort(control.Endpoint); err == nil {
			port := int(ep.Port())
			if port > 0 && !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}
	return ports
}

func (d *DPIDetector) probeWireGuardControl(ctx context.Context, dialer *net.Dialer, control WireGuardControlInfo) models.WireGuardProbe {
	probe := models.WireGuardProbe{
		Name: control.Name, Endpoint: control.Endpoint, BaselineTLSName: control.BaselineTLSName,
		BaselineTCPPort: control.BaselineTCPPort, Attempts: wireGuardProbeAttempts,
	}
	endpoint, err := netip.ParseAddrPort(control.Endpoint)
	if err != nil || !endpoint.Addr().Is4() {
		probe.Status = "CONFIG_ERROR"
		probe.ErrorMsg = fmt.Sprintf("invalid IPv4 endpoint %q", control.Endpoint)
		return probe
	}

	baselineOK, baselineErr := d.probeHTTPSBaseline(ctx, dialer, control.BaselineTLSName, endpoint.Addr().String(), control.BaselineTCPPort)
	probe.BaselineOK = baselineOK
	if !baselineOK {
		probe.Status = "BASELINE_FAILURE"
		if baselineErr != nil {
			probe.ErrorMsg = baselineErr.Error()
		}
		return probe
	}

	privateKey, err := readWireGuardBase64KeyFile(d.WireGuardPrivateKeyFile)
	if err != nil {
		probe.Status = "CONFIG_ERROR"
		probe.ErrorMsg = err.Error()
		return probe
	}
	serverPublic, err := decodeWireGuardBase64Key(control.ServerPublicKey)
	if err != nil {
		probe.Status = "CONFIG_ERROR"
		probe.ErrorMsg = "invalid server public key: " + err.Error()
		return probe
	}

	successes := 0
	var lastErr error
	for i := 0; i < wireGuardProbeAttempts; i++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ok, err := d.singleWireGuardHandshake(attemptCtx, dialer.Control, endpoint, privateKey, serverPublic)
		cancel()
		if ok {
			successes++
		} else if err != nil {
			lastErr = err
		}
	}

	switch successes {
	case wireGuardProbeAttempts:
		probe.HandshakeOK = true
		probe.Status = "OK"
	case 0:
		probe.Status = "NO_HANDSHAKE_RESPONSE"
		if lastErr != nil {
			probe.ErrorMsg = lastErr.Error()
		} else {
			probe.ErrorMsg = "no authenticated WireGuard handshake response"
		}
	default:
		probe.Status = "INCONSISTENT"
		probe.ErrorMsg = fmt.Sprintf("authenticated handshake succeeded %d/%d attempts", successes, wireGuardProbeAttempts)
	}
	return probe
}

func readWireGuardBase64KeyFile(path string) ([32]byte, error) {
	var zero [32]byte
	if path == "" {
		return zero, fmt.Errorf("WireGuard private key file is not configured")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, fmt.Errorf("read WireGuard private key: %w", err)
	}
	key, err := decodeWireGuardBase64Key(strings.TrimSpace(string(data)))
	if err != nil {
		return zero, fmt.Errorf("parse WireGuard private key: %w", err)
	}
	return key, nil
}

func decodeWireGuardBase64Key(value string) ([32]byte, error) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return out, err
	}
	if len(raw) != len(out) {
		return out, fmt.Errorf("expected 32-byte key, got %d bytes", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

func (d *DPIDetector) singleWireGuardHandshake(ctx context.Context, control func(string, string, syscall.RawConn) error, endpoint netip.AddrPort, privateKey, serverPublic [32]byte) (bool, error) {
	tun := newDiagnosticDummyTUN()
	bind := newDiagnosticWireGuardBind(control)
	dev := wgdevice.NewDevice(tun, bind, wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
	defer dev.Close()

	config := strings.Join([]string{
		"private_key=" + hex.EncodeToString(privateKey[:]),
		"public_key=" + hex.EncodeToString(serverPublic[:]),
		"endpoint=" + endpoint.String(),
		"persistent_keepalive_interval=1",
		"",
	}, "\n")
	if err := dev.IpcSet(config); err != nil {
		return false, fmt.Errorf("configure diagnostic WireGuard peer: %w", err)
	}
	started := time.Now()
	if err := dev.Up(); err != nil {
		return false, fmt.Errorf("start diagnostic WireGuard peer: %w", err)
	}
	local := bind.LocalUDPAddr()
	remote := net.UDPAddrFromAddrPort(endpoint)
	doneTrack := func() {}
	if d != nil && d.flowRegistry != nil && local != nil {
		doneTrack = d.flowRegistry.trackUDP("wireguard", endpoint.String(), local, remote, started)
	}
	defer doneTrack()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-ticker.C:
			status, err := dev.IpcGet()
			if err != nil {
				return false, fmt.Errorf("read diagnostic WireGuard state: %w", err)
			}
			if wireGuardHandshakeCompleted(status) {
				return true, nil
			}
		}
	}
}

func wireGuardHandshakeCompleted(uapi string) bool {
	for _, line := range strings.Split(uapi, "\n") {
		if !strings.HasPrefix(line, "last_handshake_time_sec=") {
			continue
		}
		return strings.TrimPrefix(line, "last_handshake_time_sec=") != "0"
	}
	return false
}

func (d *DPIDetector) analyzeWireGuard(state *models.DPIState) {
	d.analyzeWireGuardWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeWireGuardWithContext(ctx context.Context, state *models.DPIState) {
	if len(state.WireGuardProbes) < 2 {
		return
	}
	baselineOK := 0
	handshakeOK := 0
	failed := 0
	endpoints := make(map[string]bool)
	for _, probe := range state.WireGuardProbes {
		if ep, err := netip.ParseAddrPort(probe.Endpoint); err == nil {
			endpoints[ep.Addr().String()] = true
		}
		if probe.BaselineOK {
			baselineOK++
		}
		if probe.HandshakeOK {
			handshakeOK++
		}
		if probe.BaselineOK && probe.Status == "NO_HANDSHAKE_RESPONSE" {
			failed++
		}
	}
	state.WireGuardProbeReliable = len(endpoints) >= 2 && baselineOK == len(state.WireGuardProbes)
	if state.WireGuardProbeReliable && handshakeOK == len(state.WireGuardProbes) {
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "Authenticated WireGuard Noise IK handshakes succeeded 3/3 on %d independent controls; blanket WireGuard blocking is not supported.", "Аутентифицированные WireGuard Noise IK handshake успешны 3/3 на %d независимых контролях; общая блокировка WireGuard не подтверждается.", len(state.WireGuardProbes)))
		return
	}
	if state.WireGuardProbeReliable && failed == len(state.WireGuardProbes) {
		state.WireGuardHandshakeImpairment = true
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "Authenticated WireGuard handshakes received no response on %d independent controls while same-IP HTTPS/TCP baselines succeeded 3/3. This is a WireGuard-handshake differential, but responder failure/misconfiguration cannot be excluded without server-side health evidence.", "Аутентифицированные WireGuard handshake не получили ответа на %d независимых контролях, тогда как HTTPS/TCP baseline на тех же IP успешен 3/3. Это дифференциальный сигнал WireGuard handshake, но без серверных данных нельзя исключить отказ/ошибку настройки responder.", len(state.WireGuardProbes)))
	}
}

// diagnosticWireGuardBind is a minimal IPv4 WireGuard bind whose socket is
// created with the same Control callback as the rest of netdoctor's probes.
type diagnosticWireGuardBind struct {
	mu      sync.Mutex
	conn    *net.UDPConn
	control func(string, string, syscall.RawConn) error
}

func newDiagnosticWireGuardBind(control func(string, string, syscall.RawConn) error) *diagnosticWireGuardBind {
	return &diagnosticWireGuardBind{control: control}
}

func (b *diagnosticWireGuardBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, wgconn.ErrBindAlreadyOpen
	}
	lc := net.ListenConfig{Control: b.control}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("0.0.0.0", fmt.Sprint(port)))
	if err != nil {
		return nil, 0, err
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, 0, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	b.conn = udp
	actual := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	receive := func(packets [][]byte, sizes []int, eps []wgconn.Endpoint) (int, error) {
		if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 {
			return 0, fmt.Errorf("invalid WireGuard receive buffers")
		}
		n, addr, err := udp.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &wgconn.StdNetEndpoint{AddrPort: addr}
		return 1, nil
	}
	return []wgconn.ReceiveFunc{receive}, actual, nil
}

func (b *diagnosticWireGuardBind) LocalUDPAddr() *net.UDPAddr {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	addr, _ := b.conn.LocalAddr().(*net.UDPAddr)
	if addr == nil {
		return nil
	}
	copyAddr := *addr
	return &copyAddr
}

func (b *diagnosticWireGuardBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

func (b *diagnosticWireGuardBind) SetMark(mark uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil || mark == 0 {
		return nil
	}
	raw, err := b.conn.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}); err != nil {
		return err
	}
	return optErr
}

func (b *diagnosticWireGuardBind) Send(bufs [][]byte, ep wgconn.Endpoint) error {
	b.mu.Lock()
	udp := b.conn
	b.mu.Unlock()
	if udp == nil {
		return net.ErrClosed
	}
	addr, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil {
		return err
	}
	for _, buf := range bufs {
		if _, err := udp.WriteToUDPAddrPort(buf, addr); err != nil {
			return err
		}
	}
	return nil
}

func (b *diagnosticWireGuardBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	if !addr.Addr().Is4() {
		return nil, fmt.Errorf("diagnostic WireGuard bind supports IPv4 endpoints only")
	}
	return &wgconn.StdNetEndpoint{AddrPort: addr}, nil
}

func (b *diagnosticWireGuardBind) BatchSize() int { return 1 }

type diagnosticDummyTUN struct {
	closeOnce sync.Once
	closed    chan struct{}
	events    chan wgtun.Event
}

func newDiagnosticDummyTUN() *diagnosticDummyTUN {
	return &diagnosticDummyTUN{closed: make(chan struct{}), events: make(chan wgtun.Event)}
}

func (t *diagnosticDummyTUN) File() *os.File { return nil }
func (t *diagnosticDummyTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}
func (t *diagnosticDummyTUN) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (t *diagnosticDummyTUN) MTU() (int, error)                            { return 1420, nil }
func (t *diagnosticDummyTUN) Name() (string, error)                        { return "netdoctor-wg", nil }
func (t *diagnosticDummyTUN) Events() <-chan wgtun.Event                   { return t.events }
func (t *diagnosticDummyTUN) BatchSize() int                               { return 1 }
func (t *diagnosticDummyTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

var _ wgconn.Bind = (*diagnosticWireGuardBind)(nil)
var _ wgtun.Device = (*diagnosticDummyTUN)(nil)
