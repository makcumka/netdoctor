package detection

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const quicProbeAttempts = 3

// probeQUICControl performs a same-domain/same-IP differential:
// HTTPS over TCP must succeed on every baseline attempt before HTTP/3 over QUIC
// is considered usable evidence. Protocol/application errors are observations but
// are never promoted to transport blocking.
func (d *DPIDetector) probeQUICControl(ctx context.Context, dialer *net.Dialer, resolver *net.Resolver, control QUICControlInfo) models.QUICProbe {
	port := control.Port
	if port == 0 {
		port = 443
	}
	ip := control.FallbackIP
	if control.Resolve {
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err := resolver.LookupIP(ctx, "ip4", control.Domain)
		if err != nil || len(ips) == 0 {
			probe := models.QUICProbe{Domain: control.Domain, ResolvedIP: ip, Port: port, Attempts: quicProbeAttempts, Status: "BASELINE_FAILURE", ErrorClass: "DNS_ERROR"}
			if err != nil {
				probe.ErrorMsg = err.Error()
			} else {
				probe.ErrorMsg = "resolver returned no IPv4 addresses"
			}
			return probe
		}
		ip = ips[0].String()
	}

	probe := models.QUICProbe{Domain: control.Domain, ResolvedIP: ip, Port: port, Attempts: quicProbeAttempts}
	baselineOK, baselineErr := d.probeHTTPSBaseline(ctx, dialer, control.Domain, ip, port)
	probe.TCPHTTPSOK = baselineOK
	if !baselineOK {
		probe.Status = "BASELINE_FAILURE"
		probe.ErrorClass = classifyQUICError(baselineErr)
		if baselineErr != nil {
			probe.ErrorMsg = baselineErr.Error()
		}
		return probe
	}

	classes := make([]string, 0, quicProbeAttempts)
	var lastErr error
	var statusCode int
	for i := 0; i < quicProbeAttempts; i++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		code, err := d.singleHTTP3Probe(attemptCtx, dialer, control.Domain, ip, port)
		cancel()
		if err == nil {
			classes = append(classes, "OK")
			statusCode = code
			continue
		}
		lastErr = err
		classes = append(classes, classifyQUICError(err))
	}

	first := classes[0]
	for _, class := range classes[1:] {
		if class != first {
			probe.Status = "INCONSISTENT"
			probe.ErrorClass = "INCONSISTENT"
			probe.ErrorMsg = fmt.Sprintf("HTTP/3 outcomes changed across %d attempts: %s", quicProbeAttempts, strings.Join(classes, ","))
			return probe
		}
	}

	if first == "OK" {
		probe.HTTP3OK = true
		probe.HTTPStatus = statusCode
		probe.Status = "OK"
		return probe
	}

	probe.ErrorClass = first
	if lastErr != nil {
		probe.ErrorMsg = lastErr.Error()
	}
	if isQUICTransportFailure(first) {
		probe.Status = "QUIC_TRANSPORT_FAILURE"
	} else {
		probe.Status = "PROTOCOL_ERROR"
	}
	return probe
}

// probeHTTPSBaseline requires the TCP+TLS+HTTP baseline to succeed 3/3. A flaky
// baseline suppresses QUIC filtering inference instead of making QUIC look worse.
func (d *DPIDetector) probeHTTPSBaseline(ctx context.Context, dialer *net.Dialer, domain, ip string, port int) (bool, error) {
	for i := 0; i < quicProbeAttempts; i++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := d.singleHTTPSBaseline(attemptCtx, dialer, domain, ip, port)
		cancel()
		if err != nil {
			return false, fmt.Errorf("HTTPS baseline attempt %d/%d failed: %w", i+1, quicProbeAttempts, err)
		}
	}
	return true, nil
}

func (d *DPIDetector) singleHTTPSBaseline(ctx context.Context, dialer *net.Dialer, domain, ip string, port int) error {
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		d.recordFailedTCPIntent("https_baseline", domain, ip, port, started, err)
		return err
	}
	doneTrack := d.trackTCPConn("https_baseline", domain, conn, started)
	defer doneTrack()
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{ServerName: domain, RootCAs: d.TLSRootCAs, MinVersion: tls.VersionTLS12})
	_ = tlsConn.SetDeadline(time.Now().Add(d.directTLSTimeout()))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	defer tlsConn.Close()

	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetDoctor/0.2.0\r\nConnection: close\r\n\r\n", domain)
	_ = tlsConn.SetDeadline(time.Now().Add(d.directTLSTimeout()))
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// singleHTTP3Probe performs a real QUIC + TLS 1.3 + HTTP/3 request. The UDP
// socket is created with the same socket Control callback used by TCP probes, so
// SO_BINDTODEVICE / explicit SO_MARK policy stays consistent across transports.
func (d *DPIDetector) singleHTTP3Probe(ctx context.Context, dialer *net.Dialer, domain, ip string, port int) (int, error) {
	started := time.Now()
	listenConfig := net.ListenConfig{Control: dialer.Control}
	packetConn, err := listenConfig.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return 0, err
	}
	defer packetConn.Close()
	remote := &net.UDPAddr{IP: net.ParseIP(ip).To4(), Port: port}
	if remote.IP == nil {
		return 0, fmt.Errorf("invalid QUIC IPv4 target %q", ip)
	}
	doneTrack := d.trackUDPPacketConn("quic", domain, packetConn, remote, started)
	defer doneTrack()

	qTransport := &quic.Transport{Conn: packetConn}
	defer qTransport.Close()
	qConfig := &quic.Config{HandshakeIdleTimeout: 1500 * time.Millisecond, MaxIdleTimeout: 2 * time.Second}
	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{ServerName: domain, RootCAs: d.TLSRootCAs, MinVersion: tls.VersionTLS13},
		QUICConfig:      qConfig,
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return qTransport.Dial(ctx, remote, tlsCfg, cfg)
		},
	}
	defer h3Transport.Close()

	client := &http.Client{
		Transport: h3Transport,
		Timeout:   2500 * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	requestURL := "https://" + domain + "/"
	if port != 443 {
		requestURL = "https://" + net.JoinHostPort(domain, strconv.Itoa(port)) + "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, requestURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func classifyQUICError(err error) string {
	if err == nil {
		return "OK"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "TIMEOUT"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "TIMEOUT"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return "UNREACHABLE"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "REFUSED"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "timeout"), strings.Contains(lower, "no recent network activity"):
		return "TIMEOUT"
	case strings.Contains(lower, "network is unreachable"), strings.Contains(lower, "no route to host"):
		return "UNREACHABLE"
	case strings.Contains(lower, "connection refused"):
		return "REFUSED"
	case strings.Contains(lower, "certificate"), strings.Contains(lower, "tls"):
		return "TLS_ERROR"
	default:
		return "PROTOCOL_ERROR"
	}
}

func isQUICTransportFailure(class string) bool {
	return class == "TIMEOUT" || class == "UNREACHABLE" || class == "REFUSED"
}

func (d *DPIDetector) analyzeQUIC(state *models.DPIState) {
	d.analyzeQUICWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeQUICWithContext(ctx context.Context, state *models.DPIState) {
	if len(state.QUICProbes) < 2 {
		return
	}
	baselineOK := 0
	quicOK := 0
	transportFailures := 0
	controlDomains := make(map[string]bool)
	controlIPs := make(map[string]bool)
	for _, probe := range state.QUICProbes {
		if probe.Domain != "" {
			controlDomains[probe.Domain] = true
		}
		if probe.ResolvedIP != "" {
			controlIPs[probe.ResolvedIP] = true
		}
		if probe.TCPHTTPSOK {
			baselineOK++
		}
		if probe.HTTP3OK {
			quicOK++
		}
		if probe.TCPHTTPSOK && probe.Status == "QUIC_TRANSPORT_FAILURE" && isQUICTransportFailure(probe.ErrorClass) {
			transportFailures++
		}
	}
	// Strong transport inference needs two independent domain/IP controls, not two
	// aliases that terminate on the same endpoint.
	independentControls := len(controlDomains) >= 2 && len(controlIPs) >= 2
	state.QUICProbeReliable = independentControls && baselineOK == len(state.QUICProbes)
	if state.QUICProbeReliable && quicOK == 0 && transportFailures == len(state.QUICProbes) {
		state.QUICRestricted = true
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "Protocol-valid HTTP/3 probes failed at QUIC transport on %d independent controls while HTTPS/TCP to the same resolved endpoints succeeded 3/3. This supports UDP/443 QUIC-path impairment, not blanket UDP suppression.", "Корректные HTTP/3-пробы завершились транспортной ошибкой QUIC на %d независимых контролях, тогда как HTTPS/TCP к тем же endpoint успешен 3/3. Это подтверждает нарушение QUIC-пути UDP/443, но не общее подавление UDP.", len(state.QUICProbes)))
	} else if state.QUICProbeReliable && quicOK > 0 {
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "HTTP/3 over QUIC succeeded on %d/%d independent controls after a stable HTTPS/TCP baseline; blanket QUIC/UDP-443 suppression is not supported.", "HTTP/3 поверх QUIC успешен на %d/%d независимых контролях после стабильного HTTPS/TCP baseline; общее подавление QUIC/UDP-443 не подтверждается.", quicOK, len(state.QUICProbes)))
	} else if baselineOK == len(state.QUICProbes) && !independentControls {
		state.Warnings = append(state.Warnings, i18n.T(ctx, "QUIC controls are not independent (need at least two distinct domains and two distinct destination IPs); no strong QUIC filtering inference is made.", "QUIC-контроли не независимы (нужно минимум два разных домена и два разных IP назначения); сильный вывод о фильтрации QUIC не выполняется."))
	}
}
