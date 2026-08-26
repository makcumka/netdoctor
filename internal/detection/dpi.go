package detection

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	"golang.org/x/net/dns/dnsmessage"
)

type TargetInfo struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
}

type DirectTargetInfo struct {
	Domain     string `json:"domain"`
	Family     string `json:"family"`
	FallbackIP string `json:"fallback_ip"`
	Resolve    bool   `json:"resolve"`
	Suspected  bool   `json:"suspected"` // hypothesis-group membership used only for differential analysis
}

type QUICControlInfo struct {
	Domain     string `json:"domain"`
	FallbackIP string `json:"fallback_ip"`
	Resolve    bool   `json:"resolve"`
	Port       int    `json:"port,omitempty"`
}

type WireGuardControlInfo struct {
	Name            string `json:"name"`
	Endpoint        string `json:"endpoint"`          // literal IPv4:port; avoids DNS ambiguity
	ServerPublicKey string `json:"server_public_key"` // standard WireGuard base64 public key
	BaselineTLSName string `json:"baseline_tls_name"`
	BaselineTCPPort int    `json:"baseline_tcp_port,omitempty"`
}

type DPIDetector struct {
	SNITargets              []TargetInfo           `json:"sni_targets"`
	ReachabilityTargets     []TargetInfo           `json:"reachability_targets"`
	DirectTargets           []DirectTargetInfo     `json:"direct_targets"`
	ControlSNIs             []string               `json:"control_snis"`
	SuspectedSNIs           []string               `json:"suspected_snis"`
	DNSControls             []TargetInfo           `json:"dns_controls"`
	QUICControls            []QUICControlInfo      `json:"quic_controls,omitempty"`
	WireGuardControls       []WireGuardControlInfo `json:"wireguard_controls,omitempty"`
	TLSPort                 int                    `json:"tls_port,omitempty"`
	HTTPPort                int                    `json:"http_port,omitempty"`
	DNSPort                 int                    `json:"dns_port,omitempty"`
	TestSNIs                []string               `json:"-"`
	TLSRootCAs              *x509.CertPool         `json:"-"`
	DirectTLSTimeout        time.Duration          `json:"-"`
	SNITLSTimeout           time.Duration          `json:"-"`
	WireGuardPrivateKeyFile string                 `json:"-"`
	MaxConcurrency          int                    `json:"max_concurrency,omitempty"`
	flowRegistry            *probeFlowRegistry     `json:"-"`
}

func NewDPIDetector() *DPIDetector {
	return &DPIDetector{
		SNITargets: []TargetInfo{
			{IP: "77.88.55.242", Name: "Yandex"},
			{IP: "87.240.132.78", Name: "VK"},
			{IP: "217.20.147.1", Name: "MAX"},
		},
		ReachabilityTargets: []TargetInfo{
			{IP: "1.1.1.1", Name: "Cloudflare"},
			{IP: "8.8.8.8", Name: "Google DNS"},
			{IP: "104.244.42.1", Name: "Twitter/X"},
			{IP: "149.154.167.99", Name: "Telegram"},
		},
		DirectTargets: []DirectTargetInfo{
			{Domain: "instagram.com", Family: "meta", FallbackIP: "157.240.205.174", Resolve: true, Suspected: true},
			{Domain: "twitter.com", Family: "x", FallbackIP: "104.244.42.1", Resolve: true, Suspected: true},
			{Domain: "facebook.com", Family: "meta", FallbackIP: "157.240.205.35", Resolve: true, Suspected: true},
			{Domain: "rutracker.org", Family: "rutracker-cloudflare", FallbackIP: "104.21.32.39", Resolve: true, Suspected: true},
			{Domain: "telegram.org", Family: "telegram", FallbackIP: "149.154.167.99", Resolve: true, Suspected: true},
			{Domain: "ya.ru", Family: "yandex", FallbackIP: "77.88.55.242", Resolve: true, Suspected: false},
			{Domain: "vk.com", Family: "vk", FallbackIP: "87.240.132.78", Resolve: true, Suspected: false},
			{Domain: "google.com", Family: "google", FallbackIP: "142.250.74.110", Resolve: true, Suspected: false},
		},
		ControlSNIs:   []string{"ya.ru", "google.com"},
		SuspectedSNIs: []string{"twitter.com", "telegram.org", "rutracker.org", "instagram.com"},
		DNSControls: []TargetInfo{
			{IP: "1.1.1.1", Name: "Cloudflare DNS"},
			{IP: "8.8.8.8", Name: "Google DNS"},
		},
		MaxConcurrency: 8,
		flowRegistry:   newProbeFlowRegistry(),
		QUICControls: []QUICControlInfo{
			{Domain: "cloudflare.com", FallbackIP: "104.16.132.229", Resolve: true, Port: 443},
			{Domain: "google.com", FallbackIP: "142.250.74.110", Resolve: true, Port: 443},
		},
		TLSPort: 443, HTTPPort: 80, DNSPort: 53,
		TestSNIs: []string{"ya.ru", "google.com", "twitter.com", "telegram.org", "rutracker.org", "instagram.com"},
	}
}

// LoadDPIDetector loads a configurable measurement manifest. Labels such as "suspected"
// are hypotheses used for differential grouping, not ground truth about censorship.
func LoadDPIDetector(path string) (*DPIDetector, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read probe manifest: %w", err)
	}
	var d DPIDetector
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("parse probe manifest: %w", err)
	}
	if err := normalizeProbePorts(&d); err != nil {
		return nil, err
	}
	if len(d.SNITargets) < 2 || len(d.DirectTargets) < 4 || len(d.ControlSNIs) < 2 || len(d.SuspectedSNIs) < 2 || len(d.DNSControls) < 2 {
		return nil, fmt.Errorf("probe manifest requires at least 2 sni_targets, 4 direct_targets, 2 control_snis, 2 suspected_snis, and 2 dns_controls")
	}
	validateTargets := func(group string, targets []TargetInfo) error {
		for _, t := range targets {
			if t.Name == "" || net.ParseIP(t.IP) == nil || net.ParseIP(t.IP).To4() == nil {
				return fmt.Errorf("%s contains invalid IPv4 target: name=%q ip=%q", group, t.Name, t.IP)
			}
		}
		return nil
	}
	if err := validateTargets("sni_targets", d.SNITargets); err != nil {
		return nil, err
	}
	if err := validateTargets("reachability_targets", d.ReachabilityTargets); err != nil {
		return nil, err
	}
	if err := validateTargets("dns_controls", d.DNSControls); err != nil {
		return nil, err
	}

	controls, suspected := 0, 0
	for _, t := range d.DirectTargets {
		if t.Domain == "" || t.Family == "" || net.ParseIP(t.FallbackIP) == nil || net.ParseIP(t.FallbackIP).To4() == nil {
			return nil, fmt.Errorf("direct_targets contains invalid domain/family/fallback IPv4: domain=%q family=%q fallback_ip=%q", t.Domain, t.Family, t.FallbackIP)
		}
		if t.Suspected {
			suspected++
		} else {
			controls++
		}
	}
	if controls < 2 || suspected < 2 {
		return nil, fmt.Errorf("probe manifest direct_targets requires at least 2 controls and 2 suspected targets")
	}
	if len(d.QUICControls) == 1 {
		return nil, fmt.Errorf("probe manifest requires either zero QUIC controls (disabled) or at least two")
	}
	if len(d.WireGuardControls) == 1 {
		return nil, fmt.Errorf("probe manifest requires either zero WireGuard controls (disabled) or at least two independent controls")
	}
	for i := range d.WireGuardControls {
		w := &d.WireGuardControls[i]
		if w.Name == "" || w.BaselineTLSName == "" {
			return nil, fmt.Errorf("wireguard_controls requires name and baseline_tls_name")
		}
		ep, err := netip.ParseAddrPort(w.Endpoint)
		if err != nil || !ep.Addr().Is4() {
			return nil, fmt.Errorf("wireguard control %q endpoint must be literal IPv4:port: %q", w.Name, w.Endpoint)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(w.ServerPublicKey))
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("wireguard control %q has invalid base64 server_public_key", w.Name)
		}
		if w.BaselineTCPPort == 0 {
			w.BaselineTCPPort = 443
		}
		if w.BaselineTCPPort < 1 || w.BaselineTCPPort > 65535 {
			return nil, fmt.Errorf("wireguard control %q baseline_tcp_port out of range", w.Name)
		}
	}
	for i := range d.QUICControls {
		q := &d.QUICControls[i]
		if q.Domain == "" || net.ParseIP(q.FallbackIP) == nil || net.ParseIP(q.FallbackIP).To4() == nil {
			return nil, fmt.Errorf("quic_controls contains invalid domain/fallback IPv4: domain=%q fallback_ip=%q", q.Domain, q.FallbackIP)
		}
		if q.Port == 0 {
			q.Port = 443
		}
		if q.Port < 1 || q.Port > 65535 {
			return nil, fmt.Errorf("quic control port out of range: %d", q.Port)
		}
	}
	if d.MaxConcurrency == 0 {
		d.MaxConcurrency = 8
	}
	if d.MaxConcurrency < 1 || d.MaxConcurrency > 32 {
		return nil, fmt.Errorf("max_concurrency must be between 1 and 32, got %d", d.MaxConcurrency)
	}
	d.TestSNIs = append(append([]string{}, d.ControlSNIs...), d.SuspectedSNIs...)
	d.flowRegistry = newProbeFlowRegistry()
	return &d, nil
}

func (d *DPIDetector) directTLSTimeout() time.Duration {
	if d.DirectTLSTimeout > 0 {
		return d.DirectTLSTimeout
	}
	return 2500 * time.Millisecond
}

func (d *DPIDetector) sniTLSTimeout() time.Duration {
	if d.SNITLSTimeout > 0 {
		return d.SNITLSTimeout
	}
	return 1800 * time.Millisecond
}

func normalizeProbePorts(d *DPIDetector) error {
	if d.TLSPort == 0 {
		d.TLSPort = 443
	}
	if d.HTTPPort == 0 {
		d.HTTPPort = 80
	}
	if d.DNSPort == 0 {
		d.DNSPort = 53
	}
	for name, port := range map[string]int{"tls_port": d.TLSPort, "http_port": d.HTTPPort, "dns_port": d.DNSPort} {
		if port < 1 || port > 65535 {
			return fmt.Errorf("probe manifest %s must be between 1 and 65535, got %d", name, port)
		}
	}
	return nil
}

// Detect runs active network probes, then performs conservative differential inference.
// It deliberately does not claim packet injection or physical middlebox location without pcap/raw-packet evidence.
func (d *DPIDetector) Detect(ctx context.Context, dialer *net.Dialer, resolver *net.Resolver, resolverSource, ifaceName string) models.DPIState {
	d.flowRegistry = newProbeFlowRegistry()
	state := models.DPIState{
		Interface:         ifaceName,
		FilterLevel:       models.FilterLevelNone,
		DirectProbes:      []models.DirectServiceProbe{},
		DNSIntegrity:      []models.DNSIntegrityProbe{},
		SNIResults:        []models.SNITestResult{},
		PortProbes:        []models.L3PortProbeResult{},
		EndpointTTLProbes: []models.EndpointTTLProbe{},
		Evidence:          []string{},
		Warnings:          []string{},
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	pingTTLs := make(map[string]int)
	maxConcurrency := d.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = 8
	}
	sem := make(chan struct{}, maxConcurrency)

	for _, targetInfo := range d.DirectTargets {
		target := targetInfo
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			res := d.probeDirectService(ctx, dialer, resolver, resolverSource, target.Domain, target.FallbackIP, target.Resolve)
			mu.Lock()
			state.DirectProbes = append(state.DirectProbes, res)
			mu.Unlock()
		}()
	}

	allTargets := append([]TargetInfo{}, d.SNITargets...)
	allTargets = append(allTargets, d.ReachabilityTargets...)
	for _, targetInfo := range allTargets {
		target := targetInfo
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			results, ttl := d.probeTargetReachability(ctx, dialer, target, ifaceName)
			mu.Lock()
			state.PortProbes = append(state.PortProbes, results...)
			if ttl > 0 {
				pingTTLs[target.IP] = ttl
			}
			mu.Unlock()
		}()
	}

	for _, wt := range d.SNITargets {
		target := wt
		for _, sniName := range d.TestSNIs {
			sni := sniName
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				res := d.probeSNI(ctx, dialer, target, sni)
				mu.Lock()
				state.SNIResults = append(state.SNIResults, res)
				mu.Unlock()
			}()
		}
	}

	// DNS is the only UDP protocol for which this version has protocol-valid public controls.
	for _, server := range d.DNSControls {
		target := server
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			udp := d.probeDNS(ctx, dialer, target, "udp")
			tcp := d.probeDNS(ctx, dialer, target, "tcp")
			mu.Lock()
			state.PortProbes = append(state.PortProbes, udp, tcp)
			mu.Unlock()
		}()
	}

	for _, targetInfo := range d.DirectTargets {
		target := targetInfo
		if !target.Resolve {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			res := d.probeDNSIntegrity(ctx, dialer, resolver, resolverSource, target)
			mu.Lock()
			state.DNSIntegrity = append(state.DNSIntegrity, res)
			mu.Unlock()
		}()
	}

	for _, controlInfo := range d.QUICControls {
		control := controlInfo
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			res := d.probeQUICControl(ctx, dialer, resolver, control)
			mu.Lock()
			state.QUICProbes = append(state.QUICProbes, res)
			mu.Unlock()
		}()
	}

	if len(d.WireGuardControls) > 0 {
		if d.WireGuardPrivateKeyFile == "" {
			state.Warnings = append(state.Warnings, i18n.T(ctx, "WireGuard controls are configured but no client private key file was supplied; authenticated WireGuard probing is skipped.", "WireGuard-контроли настроены, но файл приватного ключа клиента не указан; аутентифицированные WireGuard-пробы пропущены."))
		} else {
			for _, controlInfo := range d.WireGuardControls {
				control := controlInfo
				wg.Add(1)
				go func() {
					defer wg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-ctx.Done():
						return
					}
					res := d.probeWireGuardControl(ctx, dialer, control)
					mu.Lock()
					state.WireGuardProbes = append(state.WireGuardProbes, res)
					mu.Unlock()
				}()
			}
		}
	}

	wg.Wait()

	sort.Slice(state.DirectProbes, func(i, j int) bool { return state.DirectProbes[i].Domain < state.DirectProbes[j].Domain })
	sort.Slice(state.DNSIntegrity, func(i, j int) bool { return state.DNSIntegrity[i].Domain < state.DNSIntegrity[j].Domain })
	sort.Slice(state.QUICProbes, func(i, j int) bool { return state.QUICProbes[i].Domain < state.QUICProbes[j].Domain })
	sort.Slice(state.WireGuardProbes, func(i, j int) bool { return state.WireGuardProbes[i].Name < state.WireGuardProbes[j].Name })
	sort.Slice(state.SNIResults, func(i, j int) bool {
		if state.SNIResults[i].TargetName == state.SNIResults[j].TargetName {
			return state.SNIResults[i].SNI < state.SNIResults[j].SNI
		}
		return state.SNIResults[i].TargetName < state.SNIResults[j].TargetName
	})
	sort.Slice(state.PortProbes, func(i, j int) bool {
		if state.PortProbes[i].TargetName == state.PortProbes[j].TargetName {
			return state.PortProbes[i].Protocol < state.PortProbes[j].Protocol
		}
		return state.PortProbes[i].TargetName < state.PortProbes[j].TargetName
	})

	d.analyzeDNSIntegrityWithContext(ctx, &state)
	d.analyzeDirectDifferentialWithContext(ctx, &state)
	d.analyzeDNSUDPWithContext(ctx, &state)
	d.analyzeQUICWithContext(ctx, &state)
	d.analyzeWireGuardWithContext(ctx, &state)
	d.analyzeSNIWithContext(ctx, &state)
	d.analyzeContextualTLSWithContext(ctx, &state)
	state.EndpointTTLProbes = d.analyzeEndpointTTLsWithContext(ctx, pingTTLs)

	if len(d.QUICControls) == 0 {
		state.Warnings = append(state.Warnings, i18n.T(ctx, "QUIC censorship is not inferred because no protocol-valid HTTP/3 controls are configured.", "Вывод о цензуре QUIC не выполняется: корректные HTTP/3-контроли не настроены."))
	}
	if len(d.WireGuardControls) == 0 {
		state.Warnings = append(state.Warnings, i18n.T(ctx, "WireGuard censorship is not inferred because no authenticated responder controls are configured.", "Вывод о цензуре WireGuard не выполняется: аутентифицированные responder-контроли не настроены."))
	}

	signalCount := 0
	if state.DNSAnswerInterference {
		signalCount++
	}
	if state.SelectiveIPFiltering {
		signalCount++
	}
	if state.ContextualTLSInterference {
		signalCount++
	}
	if state.L4UDPRestricted {
		signalCount++
	}
	if state.QUICRestricted {
		signalCount++
	}
	if state.SNIBlocking {
		signalCount++
	}

	switch {
	case signalCount > 1:
		state.FilterLevel = models.FilterLevelHybrid
		state.DifferentialSignalObserved = true
	case state.DNSAnswerInterference:
		state.FilterLevel = models.FilterLevelDNS
		state.DifferentialSignalObserved = true
	case state.SelectiveIPFiltering:
		state.FilterLevel = models.FilterLevelL3
		state.DifferentialSignalObserved = true
	case state.ContextualTLSInterference:
		state.FilterLevel = models.FilterLevelL7
		state.DifferentialSignalObserved = true
	case state.L4UDPRestricted || state.QUICRestricted:
		state.FilterLevel = models.FilterLevelL4
		state.DifferentialSignalObserved = true
	case state.SNIBlocking:
		state.FilterLevel = models.FilterLevelL7
		state.DifferentialSignalObserved = true
	default:
		state.FilterLevel = models.FilterLevelNone
		state.DifferentialSignalObserved = false
	}

	state.Summary = d.generateSummaryWithContext(ctx, &state)
	return state
}

func (d *DPIDetector) probeDNSIntegrity(ctx context.Context, dialer *net.Dialer, resolver *net.Resolver, resolverSource string, target DirectTargetInfo) models.DNSIntegrityProbe {
	res := models.DNSIntegrityProbe{Domain: target.Domain, Family: target.Family, Suspected: target.Suspected, PlainSource: resolverSource}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	plain, err := resolver.LookupIP(ctx, "ip4", target.Domain)
	if err != nil {
		res.PlainError = err.Error()
	} else {
		for _, ip := range plain {
			if ip4 := ip.To4(); ip4 != nil {
				res.PlainIPs = appendUnique(res.PlainIPs, ip4.String())
			}
		}
		sort.Strings(res.PlainIPs)
	}

	controls := []struct {
		provider string
		host     string
		ip       string
		path     string
	}{
		{provider: "Cloudflare DoH", host: "cloudflare-dns.com", ip: "1.1.1.1", path: "/dns-query"},
		{provider: "Google DoH", host: "dns.google", ip: "8.8.8.8", path: "/dns-query"},
	}
	for _, control := range controls {
		ips, err := d.lookupDoHWireIPv4(ctx, dialer, control.host, control.ip, control.path, target.Domain)
		entry := models.DNSHTTPSControl{Provider: control.provider, IPs: ips}
		if err != nil {
			entry.Error = err.Error()
		} else {
			res.SuccessfulControls++
		}
		res.HTTPSControls = append(res.HTTPSControls, entry)
	}

	// Require two independent HTTPS DNS controls. Resolver/CDN diversity by itself is not
	// enough: the plaintext answer set must be disjoint from every successful encrypted control.
	res.Divergent = len(res.PlainIPs) > 0 && res.SuccessfulControls >= 2
	if res.Divergent {
		for _, control := range res.HTTPSControls {
			if control.Error != "" || len(control.IPs) == 0 {
				continue
			}
			if setsOverlap(res.PlainIPs, control.IPs) {
				res.Divergent = false
				break
			}
		}
	}
	return res
}

func (d *DPIDetector) lookupDoHWireIPv4(ctx context.Context, dialer *net.Dialer, host, fixedIP, endpointPath, domain string) ([]string, error) {
	query, id, err := buildDNSWireAQuery(domain)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			started := time.Now()
			conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(fixedIP, port))
			if err != nil {
				if portNum, parseErr := strconv.Atoi(port); parseErr == nil {
					d.recordFailedTCPIntent("doh", host+" query="+domain, fixedIP, portNum, started, err)
				}
				return nil, err
			}
			done := d.trackTCPConn("doh", host+" query="+domain, conn, started)
			return &trackedNetConn{Conn: conn, done: done}, nil
		},
		TLSClientConfig:   &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	endpoint := "https://" + host + endpointPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); ct != "" && !strings.HasPrefix(ct, "application/dns-message") {
		return nil, fmt.Errorf("DoH unexpected content-type %q", resp.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return parseDNSWireAResponse(body, id, domain)
}

func buildDNSWireAQuery(domain string) ([]byte, uint16, error) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return nil, 0, fmt.Errorf("invalid DNS name %q: %w", domain, err)
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, fmt.Errorf("generate DNS transaction ID: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	return wire, id, nil
}

func parseDNSWireAResponse(wire []byte, expectedID uint16, domain string) ([]string, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		return nil, fmt.Errorf("parse DoH DNS wire response: %w", err)
	}
	if !msg.Header.Response {
		return nil, fmt.Errorf("DoH DNS message is not a response")
	}
	if msg.Header.ID != expectedID {
		return nil, fmt.Errorf("DoH DNS transaction ID mismatch: got=%d want=%d", msg.Header.ID, expectedID)
	}
	if msg.Header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DoH DNS rcode %s", msg.Header.RCode.String())
	}
	if len(msg.Questions) != 1 || msg.Questions[0].Type != dnsmessage.TypeA || msg.Questions[0].Class != dnsmessage.ClassINET || !strings.EqualFold(msg.Questions[0].Name.String(), strings.TrimSuffix(domain, ".")+".") {
		return nil, fmt.Errorf("DoH DNS response question does not match A query for %s", domain)
	}
	var ips []string
	for _, answer := range msg.Answers {
		if answer.Header.Type != dnsmessage.TypeA {
			continue
		}
		a, ok := answer.Body.(*dnsmessage.AResource)
		if !ok {
			return nil, fmt.Errorf("DoH A answer has unexpected body type %T", answer.Body)
		}
		ip := net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]).String()
		ips = appendUnique(ips, ip)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DoH returned no IPv4 A answers")
	}
	sort.Strings(ips)
	return ips, nil
}

func (d *DPIDetector) analyzeDNSIntegrity(state *models.DPIState) {
	d.analyzeDNSIntegrityWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeDNSIntegrityWithContext(ctx context.Context, state *models.DPIState) {
	counts := make(map[string]int)
	domainsByIP := make(map[string][]string)
	familiesByIP := make(map[string]map[string]bool)
	for _, probe := range state.DNSIntegrity {
		if !probe.Suspected || !probe.Divergent || probe.SuccessfulControls < 2 {
			continue
		}
		for _, plainIP := range probe.PlainIPs {
			confirmedDifferent := true
			for _, control := range probe.HTTPSControls {
				if control.Error == "" && containsString(control.IPs, plainIP) {
					confirmedDifferent = false
					break
				}
			}
			if !confirmedDifferent {
				continue
			}
			counts[plainIP]++
			domainsByIP[plainIP] = append(domainsByIP[plainIP], probe.Domain)
			if familiesByIP[plainIP] == nil {
				familiesByIP[plainIP] = make(map[string]bool)
			}
			familiesByIP[plainIP][probe.Family] = true
		}
	}

	bestIP, bestCount, bestFamilies := "", 0, 0
	for ip, count := range counts {
		familyCount := len(familiesByIP[ip])
		if familyCount > bestFamilies || (familyCount == bestFamilies && count > bestCount) {
			bestIP, bestCount, bestFamilies = ip, count, familyCount
		}
	}
	// Require convergence across at least three domains and three independently labelled service
	// families. This deliberately rejects a same-CDN/same-owner cluster as sufficient evidence.
	if bestCount >= 3 && bestFamilies >= 3 {
		state.DNSAnswerInterference = true
		state.DNSInterferenceIP = bestIP
		domains := domainsByIP[bestIP]
		sort.Strings(domains)
		domainSet := make(map[string]bool, len(domains))
		for _, domain := range domains {
			domainSet[domain] = true
		}

		controlSinkMembers := 0
		for i := range state.DNSIntegrity {
			probe := &state.DNSIntegrity[i]
			if domainSet[probe.Domain] {
				probe.SinkMember = true
			}
			if !probe.Suspected && probe.Divergent && containsString(probe.PlainIPs, bestIP) {
				controlSinkMembers++
				probe.SinkMember = true
			}
		}
		if controlSinkMembers > 0 {
			state.DNSInterferenceScope = "broad_dns_redirection"
		} else {
			state.DNSInterferenceScope = "suspected_group_selective"
		}

		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "Plaintext DNS on the tested egress converged to %s for %d suspected domains across %d independently labelled service families (%s), while both independent HTTPS DNS controls returned different A records for every member of that converged group. Scope=%s. This is a strong differential signal of DNS-answer interference/redirect; ordinary resolver/CDN diversity or a single service family is insufficient to trigger it.", "Обычный DNS на проверяемом egress сошёлся к %s для %d подозреваемых доменов из %d независимо размеченных семейств сервисов (%s), тогда как оба независимых HTTPS DNS-контроля вернули другие A-записи для каждого домена группы. Область=%s. Это сильный дифференциальный сигнал изменения/перенаправления DNS; обычной разницы resolver/CDN или одного семейства сервисов недостаточно.", bestIP, bestCount, bestFamilies, strings.Join(domains, ", "), state.DNSInterferenceScope))
		for i := range state.DirectProbes {
			if domainSet[state.DirectProbes[i].Domain] {
				state.DirectProbes[i].ResolutionSuspect = true
				state.DirectProbes[i].FailureInterpretation = strings.TrimSpace(state.DirectProbes[i].FailureInterpretation + i18n.T(ctx, " The domain belongs to a converged DNS-anomaly group and is excluded from transport/TLS censorship inference.", " Домен относится к группе со сходящейся DNS-аномалией и исключён из выводов о транспортной/TLS-цензуре."))
			}
		}
	}
}

func appendUnique(values []string, value string) []string {
	if containsString(values, value) {
		return values
	}
	return append(values, value)
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func setsOverlap(a, b []string) bool {
	for _, item := range a {
		if containsString(b, item) {
			return true
		}
	}
	return false
}

func (d *DPIDetector) analyzeDirectDifferential(state *models.DPIState) {
	d.analyzeDirectDifferentialWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeDirectDifferentialWithContext(ctx context.Context, state *models.DPIState) {
	failedIPs := make(map[string]bool)
	failedFamilies := make(map[string]bool)
	controlFamilies := make(map[string]bool)
	foreignControlSuccess := false

	for _, probe := range state.DirectProbes {
		if probe.ResolutionSuspect {
			continue
		}
		target, ok := d.directTarget(probe.Domain)
		if !ok {
			continue
		}
		if target.Suspected && probe.FailureStage == "TCP" && (probe.ErrorClass == "TIMEOUT" || probe.ErrorClass == "UNREACHABLE") {
			if probe.ResolvedIP != "" {
				failedIPs[probe.ResolvedIP] = true
			}
			failedFamilies[target.Family] = true
		}
		if !target.Suspected && probe.TCPConnected && probe.TLSCompleted {
			controlFamilies[target.Family] = true
			if probe.Domain == "google.com" {
				foreignControlSuccess = true
			}
		}
	}

	// Reachability filtering is an IP/path claim, so require failures across at least two
	// distinct destination IPs and two independent service families, plus two control families.
	if len(failedIPs) >= 2 && len(failedFamilies) >= 2 && len(controlFamilies) >= 2 {
		state.SelectiveIPFiltering = true
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "Pre-TLS failures reproduced across %d destination IPs and %d suspected service families while %d control families completed TCP/TLS.", "Ошибки до TLS воспроизвелись на %d IP назначения и %d подозреваемых семействах сервисов, тогда как %d контрольных семейств завершили TCP/TLS.", len(failedIPs), len(failedFamilies), len(controlFamilies)))
	}

	if foreignControlSuccess {
		state.Evidence = append(state.Evidence, i18n.T(ctx, "Foreign control google.com completed TCP/TLS; a blanket foreign-IP whitelist/drop model is not supported by this measurement.", "Зарубежный контроль google.com успешно завершил TCP/TLS; измерение не поддерживает модель общего whitelist/drop для зарубежных IP."))
	}
}

func (d *DPIDetector) analyzeContextualTLS(state *models.DPIState) {
	d.analyzeContextualTLSWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeContextualTLSWithContext(ctx context.Context, state *models.DPIState) {
	failedFamilies := make(map[string]bool)
	controlFamilies := make(map[string]bool)
	for _, probe := range state.DirectProbes {
		if probe.ResolutionSuspect {
			continue
		}
		target, ok := d.directTarget(probe.Domain)
		if !ok {
			continue
		}
		if target.Suspected {
			if probe.TCPConnected && probe.FailureStage == "TLS" && (probe.ErrorClass == "TIMEOUT" || probe.ErrorClass == "RESET") {
				failedFamilies[target.Family] = true
			}
		} else if probe.TCPConnected && probe.TLSCompleted {
			controlFamilies[target.Family] = true
		}
	}

	alternateTargets := make(map[string]bool)
	alternateSNIs := make(map[string]bool)
	for _, result := range state.SNIResults {
		if d.isSuspectedSNI(result.SNI) && result.Success {
			alternateTargets[result.TargetName] = true
			alternateSNIs[result.SNI] = true
		}
	}

	// Require independent service families and independent alternate destination/SNI controls.
	// This avoids promoting one CDN/service-family quirk into a general TLS-path signal.
	if len(failedFamilies) >= 3 && len(controlFamilies) >= 2 && len(alternateTargets) >= 2 && len(alternateSNIs) >= 2 {
		state.ContextualTLSInterference = true
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "TLS-stage failures reproduced across %d suspected service families while %d control families completed TLS; the suspected SNI set also completed TLS across %d alternate destination IP groups and %d distinct SNI names. The anomaly is destination-context dependent, not SNI-only.", "Ошибки на стадии TLS воспроизвелись в %d подозреваемых семействах сервисов, тогда как %d контрольных семейств завершили TLS; набор подозреваемых SNI также завершил TLS на %d группах альтернативных IP назначения и %d различных SNI. Аномалия зависит от контекста назначения, а не только от SNI.", len(failedFamilies), len(controlFamilies), len(alternateTargets), len(alternateSNIs)))
	}
}

func (d *DPIDetector) analyzeDNSUDP(state *models.DPIState) {
	d.analyzeDNSUDPWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeDNSUDPWithContext(ctx context.Context, state *models.DPIState) {
	udpTotal, udpOK, udpTransportFailures, udpValidationErrors := 0, 0, 0, 0
	tcpTotal, tcpOK := 0, 0
	for _, p := range state.PortProbes {
		if strings.HasPrefix(p.Protocol, "UDP:") && strings.Contains(p.Protocol, "(DNS-valid)") {
			udpTotal++
			switch p.Status {
			case "OK":
				udpOK++
			case "NO_RESP", "TIMEOUT", "UNREACHABLE", "REFUSED", "RESET":
				udpTransportFailures++
			default:
				udpValidationErrors++
			}
		}
		if strings.HasPrefix(p.Protocol, "TCP:") && strings.Contains(p.Protocol, "(DNS-valid)") {
			tcpTotal++
			if p.Status == "OK" {
				tcpOK++
			}
		}
	}

	state.UDPProbeReliable = udpTotal >= 2 && tcpTotal >= 2 && tcpOK == tcpTotal
	if state.UDPProbeReliable && udpOK == 0 && udpTransportFailures == udpTotal {
		state.L4UDPRestricted = true
		state.Evidence = append(state.Evidence, i18n.T(ctx, "Protocol-valid DNS queries had transport-level failure over UDP/53 to both controls while the same DNS queries succeeded over TCP/53.", "Корректные DNS-запросы получили транспортную ошибку по UDP/53 на обоих контролях, тогда как те же запросы успешно прошли по TCP/53."))
	} else if state.UDPProbeReliable && udpOK > 0 {
		state.Evidence = append(state.Evidence, i18n.T(ctx, "At least one protocol-valid public DNS UDP/53 probe succeeded; blanket UDP/53 transport impairment is not supported.", "Минимум одна корректная публичная DNS-проба по UDP/53 успешна; общий транспортный сбой UDP/53 не подтверждается."))
	}
	if udpValidationErrors > 0 {
		state.Warnings = append(state.Warnings, i18n.Tf(ctx, "%d UDP DNS control probe(s) received/processed traffic but failed DNS-message validation; this is not classified as L4 UDP suppression.", "%d контрольных UDP DNS-проб получили/обработали трафик, но не прошли валидацию DNS-сообщения; это не классифицируется как подавление UDP на L4.", udpValidationErrors))
	}
}

func (d *DPIDetector) analyzeSNI(state *models.DPIState) {
	d.analyzeSNIWithContext(context.Background(), state)
}

func (d *DPIDetector) analyzeSNIWithContext(ctx context.Context, state *models.DPIState) {
	perTarget := make(map[string][]models.SNITestResult)
	for _, result := range state.SNIResults {
		perTarget[result.TargetName] = append(perTarget[result.TargetName], result)
	}

	differentialTargets := 0
	controlTargets := 0
	blockedOutcomeBySNI := make(map[string]map[string]bool)
	for targetName, results := range perTarget {
		controlSuccesses := make(map[string]bool)
		blockedFailures := 0
		blockedSuccesses := 0
		for _, result := range results {
			if d.isControlSNI(result.SNI) && result.Success {
				controlSuccesses[result.SNI] = true
			}
			if d.isSuspectedSNI(result.SNI) {
				if blockedOutcomeBySNI[result.SNI] == nil {
					blockedOutcomeBySNI[result.SNI] = make(map[string]bool)
				}
				blockedOutcomeBySNI[result.SNI][targetName] = result.Success
				if result.Success {
					blockedSuccesses++
				} else if result.ErrorType == "RESET" || result.ErrorType == "TIMEOUT" {
					blockedFailures++
				}
			}
		}
		controlSuccess := len(controlSuccesses) >= 2
		if controlSuccess {
			controlTargets++
		}
		// Require two same-destination control SNIs and multiple consistent suspected-SNI failures.
		if controlSuccess && blockedFailures >= 2 && blockedSuccesses == 0 {
			differentialTargets++
		}
	}

	state.SNIControlPassed = controlTargets > 0
	state.SNIBlocking = differentialTargets >= 2
	if state.SNIBlocking {
		state.Evidence = append(state.Evidence, i18n.Tf(ctx, "SNI-dependent TLS interference reproduced on %d destination IPs: control SNIs succeeded while multiple suspected SNIs consistently reset/timed out.", "TLS-вмешательство, зависящее от SNI, воспроизвелось на %d IP назначения: контрольные SNI успешны, тогда как несколько подозреваемых SNI стабильно получают reset/timeout.", differentialTargets))
	} else if controlTargets > 0 {
		blockedSuccess := 0
		for _, result := range state.SNIResults {
			if d.isSuspectedSNI(result.SNI) && result.Success {
				blockedSuccess++
			}
		}
		if blockedSuccess > 0 {
			state.Evidence = append(state.Evidence, i18n.Tf(ctx, "%d suspected/blocked SNI probes completed TLS on control destination IPs; SNI alone is insufficient to explain the observed blocking.", "%d подозреваемых SNI-проб успешно завершили TLS на контрольных IP назначения; одного SNI недостаточно для объяснения наблюдаемого нарушения.", blockedSuccess))
		}
	}

	for _, targetMap := range blockedOutcomeBySNI {
		seenSuccess, seenFailure := false, false
		for _, success := range targetMap {
			if success {
				seenSuccess = true
			} else {
				seenFailure = true
			}
		}
		if seenSuccess && seenFailure {
			state.InconsistentSNI = true
			break
		}
	}
}

func (d *DPIDetector) directTarget(domain string) (DirectTargetInfo, bool) {
	for _, target := range d.DirectTargets {
		if target.Domain == domain {
			return target, true
		}
	}
	return DirectTargetInfo{}, false
}

func (d *DPIDetector) directTargetSuspected(domain string) bool {
	target, ok := d.directTarget(domain)
	return ok && target.Suspected
}

func (d *DPIDetector) probeDirectService(ctx context.Context, dialer *net.Dialer, resolver *net.Resolver, resolverSource, domain, fallbackIP string, resolve bool) models.DirectServiceProbe {
	targetIP := fallbackIP
	resolutionSourceUsed := "manifest_fallback"
	resolutionError := ""
	if resolve {
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		if ips, err := resolver.LookupIP(ctx, "ip4", domain); err == nil && len(ips) > 0 {
			targetIP = ips[0].String()
			if resolverSource == "" {
				resolverSource = "system_dns"
			}
			resolutionSourceUsed = resolverSource
		} else if err != nil {
			resolutionError = err.Error()
		}
	}

	const attempts = 3
	results := make([]models.DirectServiceProbe, 0, attempts)
	for attempt := 1; attempt <= attempts; attempt++ {
		res := d.probeDirectOnce(ctx, dialer, domain, targetIP)
		res.Attempts = attempts
		res.ResolutionSource = resolutionSourceUsed
		res.ResolutionError = resolutionError
		results = append(results, res)
	}

	first := results[0]
	for _, res := range results[1:] {
		if res.Status != first.Status || res.FailureStage != first.FailureStage || res.ErrorClass != first.ErrorClass {
			return models.DirectServiceProbe{
				Domain: domain, ResolvedIP: targetIP, ResolutionSource: resolutionSourceUsed, ResolutionError: resolutionError,
				Status: "TRANSIENT_FAILURE", EndToEndFailed: false, FailureInterpretation: i18n.T(ctx, "Probe outcome changed across 3 attempts; excluded from censorship inference", "Результат пробы менялся между 3 попытками; исключено из выводов о цензуре"), ErrorClass: "INCONSISTENT", Attempts: attempts,
			}
		}
	}
	first.Attempts = attempts
	return first
}

func (d *DPIDetector) probeDirectOnce(ctx context.Context, dialer *net.Dialer, domain, targetIP string) models.DirectServiceProbe {
	res := models.DirectServiceProbe{Domain: domain, ResolvedIP: targetIP}
	start := time.Now()
	tcpConn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(targetIP, strconv.Itoa(d.TLSPort)))
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		d.recordFailedTCPIntent("direct", domain, targetIP, d.TLSPort, start, err)
		res.EndToEndFailed = true
		res.FailureStage = "TCP"
		res.ErrorClass = classifyNetworkError(err)
		res.Status = "TCP_" + res.ErrorClass
		res.FailureInterpretation = i18n.T(ctx, "TCP connection failed; this observation alone does not identify censorship or the drop location", "TCP-соединение не установлено; одного этого наблюдения недостаточно для определения цензуры или места потери")
		res.ErrorMsg = err.Error()
		return res
	}
	res.TCPConnected = true
	doneTrack := d.trackTCPConn("direct", domain, tcpConn, start)
	defer doneTrack()
	defer tcpConn.Close()

	tlsConn := tls.Client(tcpConn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12, RootCAs: d.TLSRootCAs})
	_ = tlsConn.SetDeadline(time.Now().Add(d.directTLSTimeout()))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.EndToEndFailed = true
		res.FailureStage = "TLS"
		res.ErrorClass, res.ResetObserved = classifyTLSError(err)
		res.Status = "TLS_" + res.ErrorClass
		res.FailureInterpretation = i18n.T(ctx, "TLS handshake failed after TCP connection; DPI is one possible cause, but endpoint/network/TLS failures must be excluded with controls", "TLS handshake завершился ошибкой после установки TCP; DPI — одна из возможных причин, но ошибки endpoint/сети/TLS должны быть исключены контрольными пробами")
		res.ErrorMsg = err.Error()
		return res
	}
	res.TLSCompleted = true

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetDoctor/0.2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", domain)
	_ = tlsConn.SetDeadline(time.Now().Add(d.directTLSTimeout()))
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		res.EndToEndFailed = true
		res.FailureStage = "HTTP"
		res.ErrorClass = "WRITE_ERROR"
		res.Status = "HTTP_ERROR"
		res.ErrorMsg = err.Error()
		res.FailureInterpretation = i18n.T(ctx, "TLS succeeded but HTTP request write failed", "TLS успешен, но запись HTTP-запроса завершилась ошибкой")
		return res
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		res.EndToEndFailed = true
		res.FailureStage = "HTTP"
		res.ErrorClass = "READ_ERROR"
		res.Status = "HTTP_ERROR"
		res.ErrorMsg = err.Error()
		res.FailureInterpretation = i18n.T(ctx, "TLS succeeded but no valid HTTP response was received", "TLS успешен, но корректный HTTP-ответ не получен")
		return res
	}
	defer resp.Body.Close()
	res.HTTPStatus = resp.StatusCode
	res.HTTPCompleted = true
	res.Status = "OK"
	res.EndToEndFailed = false
	return res
}

func classifyNetworkError(err error) string {
	if err == nil {
		return "NONE"
	}
	lower := strings.ToLower(err.Error())
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "TIMEOUT"
	}
	switch {
	case strings.Contains(lower, "refused"):
		return "REFUSED"
	case strings.Contains(lower, "network is unreachable"), strings.Contains(lower, "no route to host"), strings.Contains(lower, "unreachable"):
		return "UNREACHABLE"
	case strings.Contains(lower, "reset"):
		return "RESET"
	default:
		return "ERROR"
	}
}

func classifyTLSError(err error) (string, bool) {
	if err == nil {
		return "NONE", false
	}
	lower := strings.ToLower(err.Error())
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "TIMEOUT", false
	}
	if strings.Contains(lower, "connection reset") || strings.Contains(lower, "reset by peer") {
		return "RESET", true
	}
	if strings.Contains(lower, "eof") {
		return "EOF", false
	}
	if strings.Contains(lower, "certificate") || strings.Contains(lower, "x509") {
		return "CERTIFICATE", false
	}
	return "ERROR", false
}

func (d *DPIDetector) isControlSNI(sni string) bool {
	for _, candidate := range d.ControlSNIs {
		if sni == candidate {
			return true
		}
	}
	return false
}

func (d *DPIDetector) isSuspectedSNI(sni string) bool {
	for _, candidate := range d.SuspectedSNIs {
		if sni == candidate {
			return true
		}
	}
	return false
}

func (d *DPIDetector) probeTargetReachability(ctx context.Context, dialer *net.Dialer, target TargetInfo, ifaceName string) ([]models.L3PortProbeResult, int) {
	results := []models.L3PortProbeResult{}
	icmpStatus, icmpTTL, latency, icmpErr := d.pingCheck(ctx, target.IP, ifaceName)
	results = append(results, models.L3PortProbeResult{
		Target: target.IP, TargetName: target.Name,
		Protocol: "ICMP", Status: icmpStatus, LatencyMs: latency, ErrorMsg: icmpErr,
	})

	for _, p := range []struct {
		port  int
		proto string
	}{{d.HTTPPort, fmt.Sprintf("TCP:%d", d.HTTPPort)}, {d.TLSPort, fmt.Sprintf("TCP:%d", d.TLSPort)}} {
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(target.IP, strconv.Itoa(p.port)))
		status := "OK"
		errMsg := ""
		if err != nil {
			d.recordFailedTCPIntent("reachability", target.Name+" "+p.proto, target.IP, p.port, start, err)
			status = classifyNetworkError(err)
			errMsg = err.Error()
		} else {
			doneTrack := d.trackTCPConn("reachability", target.Name+" "+p.proto, conn, start)
			_ = conn.Close()
			doneTrack()
		}
		results = append(results, models.L3PortProbeResult{
			Target: target.IP, TargetName: target.Name,
			Protocol: p.proto, Status: status, LatencyMs: time.Since(start).Milliseconds(), ErrorMsg: errMsg,
		})
	}
	return results, icmpTTL
}

func (d *DPIDetector) pingCheck(ctx context.Context, ip, ifaceName string) (string, int, int64, string) {
	args := []string{"-c", "1", "-W", "1"}
	if ifaceName != "" {
		args = append(args, "-I", ifaceName)
	}
	args = append(args, ip)
	cmd := exec.CommandContext(ctx, "ping", args...)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return "NO_RESP", 0, latency, strings.TrimSpace(string(out))
	}
	outStr := string(out)
	ttl := 0
	if idx := strings.Index(outStr, "ttl="); idx != -1 {
		fmt.Sscanf(outStr[idx+4:], "%d", &ttl)
	}
	return "OK", ttl, latency, ""
}

func dnsQueryPayload() []byte {
	query := []byte("\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
	var id [2]byte
	if _, err := rand.Read(id[:]); err == nil {
		query[0], query[1] = id[0], id[1]
	} else {
		// Extremely unlikely fallback; uniqueness is useful but not a security boundary here.
		binary.BigEndian.PutUint16(query[:2], uint16(time.Now().UnixNano()))
	}
	return query
}

func validateDNSResponse(query, response []byte) error {
	if len(query) < 12 || len(response) < 12 {
		return fmt.Errorf("DNS message shorter than header")
	}
	if response[0] != query[0] || response[1] != query[1] {
		return fmt.Errorf("DNS transaction ID mismatch")
	}
	// QR must indicate response, and opcode must match the query.
	if response[2]&0x80 == 0 {
		return fmt.Errorf("DNS QR bit is not set")
	}
	if response[2]&0x78 != query[2]&0x78 {
		return fmt.Errorf("DNS opcode mismatch")
	}
	queryQuestions := binary.BigEndian.Uint16(query[4:6])
	responseQuestions := binary.BigEndian.Uint16(response[4:6])
	if queryQuestions == 0 || responseQuestions != queryQuestions {
		return fmt.Errorf("DNS question count mismatch: query=%d response=%d", queryQuestions, responseQuestions)
	}
	return nil
}

func (d *DPIDetector) probeDNS(ctx context.Context, dialer *net.Dialer, target TargetInfo, network string) models.L3PortProbeResult {
	protocol := fmt.Sprintf("UDP:%d (DNS-valid)", d.DNSPort)
	if network == "tcp" {
		protocol = fmt.Sprintf("TCP:%d (DNS-valid)", d.DNSPort)
	}
	result := models.L3PortProbeResult{Target: target.IP, TargetName: target.Name, Protocol: protocol}
	var lastErr error
	start := time.Now()
	for attempt := 0; attempt < 3; attempt++ {
		if network == "udp" {
			lastErr = d.singleDNSUDP(ctx, dialer, target.IP)
		} else {
			lastErr = d.singleDNSTCP(ctx, dialer, target.IP)
		}
		if lastErr == nil {
			result.Status = "OK"
			result.LatencyMs = time.Since(start).Milliseconds()
			return result
		}
	}
	result.Status = classifyNetworkError(lastErr)
	if network == "udp" && result.Status == "TIMEOUT" {
		result.Status = "NO_RESP"
	}
	if lastErr != nil {
		result.ErrorMsg = lastErr.Error()
	}
	result.LatencyMs = time.Since(start).Milliseconds()
	return result
}

func (d *DPIDetector) singleDNSUDP(ctx context.Context, dialer *net.Dialer, ip string) error {
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(ip, strconv.Itoa(d.DNSPort)))
	if err != nil {
		return err
	}
	doneTrack := d.trackUDPConn("dns_udp", ip, conn, started)
	defer doneTrack()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	query := dnsQueryPayload()
	if _, err := conn.Write(query); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	return validateDNSResponse(query, buf[:n])
}

func (d *DPIDetector) singleDNSTCP(ctx context.Context, dialer *net.Dialer, ip string) error {
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(d.DNSPort)))
	if err != nil {
		d.recordFailedTCPIntent("dns_tcp", ip, ip, d.DNSPort, started, err)
		return err
	}
	doneTrack := d.trackTCPConn("dns_tcp", ip, conn, started)
	defer doneTrack()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	query := dnsQueryPayload()
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return err
	}
	var sizeBuf [2]byte
	if _, err := io.ReadFull(conn, sizeBuf[:]); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(sizeBuf[:]))
	if size < 12 || size > 65535 {
		return fmt.Errorf("invalid DNS TCP response size %d", size)
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(conn, response); err != nil {
		return err
	}
	return validateDNSResponse(query, response)
}

func (d *DPIDetector) probeSNI(ctx context.Context, dialer *net.Dialer, target TargetInfo, sni string) models.SNITestResult {
	const attempts = 3
	results := make([]models.SNITestResult, 0, attempts)
	for attempt := 0; attempt < attempts; attempt++ {
		results = append(results, d.probeSNIOnce(ctx, dialer, target, sni))
	}
	first := results[0]
	for _, result := range results[1:] {
		if result.Success != first.Success || result.ErrorType != first.ErrorType {
			return models.SNITestResult{
				TargetIP: target.IP, TargetName: target.Name, SNI: sni,
				Success: false, ErrorType: "INCONSISTENT", ErrorMsg: "probe outcome changed across 3 attempts", Attempts: attempts,
			}
		}
		first.ResetObserved = first.ResetObserved || result.ResetObserved
	}
	first.Attempts = attempts
	return first
}

func (d *DPIDetector) probeSNIOnce(ctx context.Context, dialer *net.Dialer, target TargetInfo, sni string) models.SNITestResult {
	res := models.SNITestResult{TargetIP: target.IP, TargetName: target.Name, SNI: sni}
	started := time.Now()
	tcpConn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(target.IP, strconv.Itoa(d.TLSPort)))
	if err != nil {
		d.recordFailedTCPIntent("sni", target.Name+" sni="+sni, target.IP, d.TLSPort, started, err)
		res.ErrorType = "TCP_" + classifyNetworkError(err)
		res.ErrorMsg = err.Error()
		return res
	}
	doneTrack := d.trackTCPConn("sni", target.Name+" sni="+sni, tcpConn, started)
	defer doneTrack()
	defer tcpConn.Close()

	tlsConn := tls.Client(tcpConn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // intentional: SNI differential test uses destination IPs unrelated to the SNI
		MinVersion:         tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(d.sniTLSTimeout()))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.ErrorType, res.ResetObserved = classifyTLSError(err)
		res.ErrorMsg = err.Error()
		return res
	}

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: NetDoctor/0.2.0\r\nConnection: close\r\n\r\n", sni)
	_ = tlsConn.SetDeadline(time.Now().Add(d.sniTLSTimeout()))
	if _, err := tlsConn.Write([]byte(req)); err == nil {
		if resp, readErr := http.ReadResponse(bufio.NewReader(tlsConn), nil); readErr == nil && resp != nil {
			res.HTTPStatus = resp.StatusCode
			_ = resp.Body.Close()
		}
	}
	res.Success = true
	res.ErrorType = "NONE"
	return res
}

func (d *DPIDetector) analyzeEndpointTTLs(pingTTLs map[string]int) []models.EndpointTTLProbe {
	return d.analyzeEndpointTTLsWithContext(context.Background(), pingTTLs)
}

func (d *DPIDetector) analyzeEndpointTTLsWithContext(ctx context.Context, pingTTLs map[string]int) []models.EndpointTTLProbe {
	probes := make([]models.EndpointTTLProbe, 0, len(pingTTLs))
	for ip, ttl := range pingTTLs {
		hops := estimateHops(ttl)
		probes = append(probes, models.EndpointTTLProbe{
			Target: ip, ResponseTTL: ttl, EstimatedHops: hops,
			Description: i18n.Tf(ctx, "Endpoint reply TTL; approximate path length %d hops (initial TTL inferred, not observed)", "TTL ответа endpoint; приблизительная длина пути %d hop (начальный TTL оценён, а не наблюдается напрямую)", hops),
		})
	}
	sort.Slice(probes, func(i, j int) bool { return probes[i].Target < probes[j].Target })
	return probes
}

func estimateHops(ttl int) int {
	if ttl <= 0 {
		return 0
	}
	if ttl <= 64 {
		return 64 - ttl
	}
	if ttl <= 128 {
		return 128 - ttl
	}
	return 255 - ttl
}

func (d *DPIDetector) generateSummary(state *models.DPIState) string {
	return d.generateSummaryWithContext(context.Background(), state)
}

func (d *DPIDetector) generateSummaryWithContext(ctx context.Context, state *models.DPIState) string {
	var signals []string
	if state.DNSAnswerInterference {
		signals = append(signals, i18n.T(ctx, "plaintext DNS answer interference versus HTTPS DNS control", "искажение ответов обычного DNS относительно HTTPS DNS-контроля"))
	}
	if state.SelectiveIPFiltering {
		signals = append(signals, i18n.T(ctx, "selective pre-TLS reachability differences", "выборочные различия доступности до TLS"))
	}
	if state.ContextualTLSInterference {
		signals = append(signals, i18n.T(ctx, "destination-context TLS-stage interference", "TLS-вмешательство, зависящее от назначения"))
	}
	if state.L4UDPRestricted {
		signals = append(signals, i18n.T(ctx, "UDP/53 impairment relative to TCP/53 controls", "нарушение UDP/53 относительно контролей TCP/53"))
	}
	if state.QUICRestricted {
		signals = append(signals, i18n.T(ctx, "HTTP/3 QUIC impairment relative to HTTPS/TCP controls", "нарушение HTTP/3 QUIC относительно HTTPS/TCP-контролей"))
	}
	if state.SNIBlocking {
		signals = append(signals, i18n.T(ctx, "reproducible SNI-dependent TLS interference", "воспроизводимое TLS-вмешательство, зависящее от SNI"))
	}
	if len(signals) == 0 {
		return i18n.T(ctx, "No censorship mechanism was proven by the current comparative probes. Individual endpoint failures may still be present; inspect the raw stage results.", "Текущие сравнительные пробы не доказали ни один механизм цензуры. Ошибки отдельных endpoint всё ещё могут присутствовать; проверьте исходные результаты стадий.")
	}
	var sb bytes.Buffer
	sb.WriteString(i18n.T(ctx, "Observed filtering signals: ", "Наблюдаемые сигналы фильтрации: "))
	sb.WriteString(strings.Join(signals, "; "))
	sb.WriteString(i18n.T(ctx, ". These are differential observations, not proof of a specific ISP device or physical drop location.", ". Это дифференциальные наблюдения, а не доказательство конкретного устройства провайдера или физического места потери."))
	return sb.String()
}
