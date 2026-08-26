package collectors

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

type ContextKey string

const ContextKeyInterface ContextKey = "target_interface"
const ContextKeyPcapOut ContextKey = "pcap_out"
const ContextKeySocketMark ContextKey = "socket_mark"

// LinuxCollector implements data collection for Linux systems using native tools.
type LinuxCollector struct {
	dpiDetector *detection.DPIDetector
}

func NewLinuxCollector() *LinuxCollector {
	return &LinuxCollector{dpiDetector: detection.NewDPIDetector()}
}

func (c *LinuxCollector) SetProbeManifest(path string) error {
	detector, err := detection.LoadDPIDetector(path)
	if err != nil {
		return err
	}
	c.dpiDetector = detector
	return nil
}

func (c *LinuxCollector) SetWireGuardPrivateKeyFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("WireGuard private key file %s is accessible by group/others; require mode 0600 or stricter", path)
	}
	c.dpiDetector.WireGuardPrivateKeyFile = path
	return nil
}

// Collect gathers current network status from system commands and active probes.
func (c *LinuxCollector) Collect(ctx context.Context) (*models.NetworkState, error) {
	state := &models.NetworkState{
		Interfaces: make(map[string]interface{}),
		Routes:     []interface{}{},
		Metadata:   make(map[string]string),
		Firewall: models.FirewallState{
			Rules:      []string{},
			TableRules: make(map[string][]string),
			Extra:      make(map[string]interface{}),
		},
	}

	targetIface, _ := ctx.Value(ContextKeyInterface).(string)
	pcapOut, _ := ctx.Value(ContextKeyPcapOut).(string)
	socketMarkRaw, _ := ctx.Value(ContextKeySocketMark).(string)
	var socketMark *int
	if socketMarkRaw != "" {
		value, err := strconv.ParseUint(socketMarkRaw, 0, 32)
		if err != nil || value == 0 {
			return nil, fmt.Errorf("invalid --socket-mark %q: expected a non-zero integer such as 0x2023", socketMarkRaw)
		}
		parsed := int(value)
		socketMark = &parsed
	}
	if targetIface != "" {
		if _, err := net.InterfaceByName(targetIface); err != nil {
			return nil, fmt.Errorf("invalid interface %q: %w", targetIface, err)
		}
		state.Metadata["target_interface"] = targetIface
	}

	if output, err := c.runCommand(ctx, "ip", "addr"); err == nil {
		state.Interfaces["parsed"] = c.parseIPAddr(output) // IPv4 compatibility view
		state.Interfaces["parsed_ipv6"] = c.parseIPv6Addr(output)
		state.Interfaces["link_up"] = c.parseIPLinkUp(output)
		state.Metadata["ip_addr"] = output
	}

	if output, err := c.runCommand(ctx, "ip", "route"); err == nil {
		state.Routes = c.parseIPRoute(output)
		state.Metadata["ip_route"] = output
	}
	if output, err := c.runCommand(ctx, "ip", "-6", "route"); err == nil {
		state.Metadata["ip6_route"] = output
	}

	state.DNS = c.parseResolvConf("/etc/resolv.conf")
	state.Connectivity = c.checkConnectivity(ctx)
	c.collectRoutingRules(ctx, state)
	c.checkSelectedEgressConnectivity(ctx, state, targetIface, socketMark)

	c.collectAdvancedRoutes(ctx, state)
	c.collectSysctl(ctx, state)
	c.collectConntrack(ctx, state)
	c.collectAdvancedIptables(ctx, state)
	c.collectAdvancedNftables(ctx, state)
	c.collectListeningPorts(ctx, state)
	if err := c.checkDPI(ctx, state, targetIface, pcapOut, socketMark); err != nil {
		return nil, err
	}
	c.detectProxyAndVPN(ctx, state)
	state.DPI.LocalInterceptionPossible = state.Proxy.HasRedirect || state.Proxy.HasTPROXY || state.Routing.PolicyRouting
	state.Measurement = assessMeasurementQualityWithContext(ctx, state)

	return state, nil
}

func assessMeasurementQuality(state *models.NetworkState) models.MeasurementQuality {
	return assessMeasurementQualityWithContext(context.Background(), state)
}

func assessMeasurementQualityWithContext(ctx context.Context, state *models.NetworkState) models.MeasurementQuality {
	q := models.MeasurementQuality{
		Grade:                     "D",
		InterfaceBound:            state.DPI.EgressBound,
		InterfaceObserved:         state.DPI.EgressCaptureObserved,
		LocalInterceptionPossible: state.DPI.LocalInterceptionPossible,
		UDPControlReliable:        state.DPI.UDPProbeReliable,
		QUICControlsTotal:         len(state.DPI.QUICProbes),
		WireGuardControlsTotal:    len(state.DPI.WireGuardProbes),
	}
	if state.Connectivity.SelectedEgressTested {
		q.ConnectivityScope = "selected_interface"
		q.ConnectivityControlOK = state.Connectivity.SelectedEgressOnline
	} else {
		q.ConnectivityScope = "host_routing"
		q.ConnectivityControlOK = state.Connectivity.IsOnline
	}
	q.DNSHTTPSControlsMin = -1
	for _, probe := range state.DPI.DNSIntegrity {
		if q.DNSHTTPSControlsMin == -1 || probe.SuccessfulControls < q.DNSHTTPSControlsMin {
			q.DNSHTTPSControlsMin = probe.SuccessfulControls
		}
	}
	if q.DNSHTTPSControlsMin < 0 {
		q.DNSHTTPSControlsMin = 0
	}
	for _, probe := range state.DPI.QUICProbes {
		if probe.HTTP3OK {
			q.QUICControlsSuccessful++
		}
	}
	for _, probe := range state.DPI.WireGuardProbes {
		if probe.HandshakeOK {
			q.WireGuardControlsSuccessful++
		}
	}

	addConsistency := func(consistent bool) {
		q.ProbeGroupsEvaluated++
		if consistent {
			q.ConsistentProbeGroups++
		}
	}
	for _, probe := range state.DPI.DirectProbes {
		if probe.Attempts > 1 {
			addConsistency(probe.Status != "TRANSIENT_FAILURE" && probe.ErrorClass != "INCONSISTENT")
		}
	}
	for _, probe := range state.DPI.SNIResults {
		if probe.Attempts > 1 {
			addConsistency(probe.ErrorType != "INCONSISTENT")
		}
	}
	for _, probe := range state.DPI.QUICProbes {
		if probe.Attempts > 1 {
			addConsistency(probe.Status != "INCONSISTENT")
		}
	}
	for _, probe := range state.DPI.WireGuardProbes {
		if probe.Attempts > 1 {
			addConsistency(probe.Status != "INCONSISTENT")
		}
	}
	if q.ProbeGroupsEvaluated > 0 {
		q.ConsistencyRatio = float64(q.ConsistentProbeGroups) / float64(q.ProbeGroupsEvaluated)
	}

	if !q.ConnectivityControlOK {
		if q.ConnectivityScope == "selected_interface" {
			q.Limitations = append(q.Limitations, i18n.T(ctx, "Interface-bound connectivity controls did not establish internet access on the selected egress.", "Контроли доступности, привязанные к интерфейсу, не подтвердили доступ в Интернет через выбранный egress."))
		} else {
			q.Limitations = append(q.Limitations, i18n.T(ctx, "Host-routing IPv4/IPv6 connectivity controls did not establish internet access.", "Контроли доступности IPv4/IPv6 через маршрутизацию хоста не подтвердили доступ в Интернет."))
		}
	}
	if !q.InterfaceBound {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "No explicit egress interface was requested; active probes follow host routing policy.", "Явный egress-интерфейс не указан; активные пробы следуют политике маршрутизации хоста."))
	}
	if q.InterfaceBound && !q.InterfaceObserved {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "Sockets were interface-bound, but no AF_PACKET capture independently observed the selected interface.", "Сокеты привязаны к интерфейсу, но AF_PACKET capture независимо не подтвердил выбранный интерфейс."))
	}
	if q.LocalInterceptionPossible {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "Local transparent-proxy and/or policy-routing state can still influence path attribution.", "Локальный transparent proxy и/или policy routing всё ещё могут влиять на атрибуцию пути."))
	}
	if q.DNSHTTPSControlsMin < 2 && len(state.DPI.DNSIntegrity) > 0 {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "Fewer than two encrypted DNS controls succeeded for at least one DNS integrity probe.", "Минимум для одной проверки целостности DNS успешно сработало менее двух encrypted-DNS контролей."))
	}
	if !q.UDPControlReliable && len(state.DPI.PortProbes) > 0 {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "UDP/53 versus TCP/53 differential controls were not fully reliable.", "Дифференциальные контроли UDP/53 относительно TCP/53 были не полностью надёжны."))
	}
	if q.QUICControlsTotal > 0 && !state.DPI.QUICProbeReliable {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "HTTP/3 controls lacked a stable/independent comparison baseline.", "У HTTP/3-контролей отсутствовал стабильный/независимый baseline для сравнения."))
	}
	if q.WireGuardControlsTotal == 0 {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "Authenticated WireGuard controls were not configured.", "Аутентифицированные WireGuard-контроли не настроены."))
	} else if !state.DPI.WireGuardProbeReliable {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "WireGuard controls lacked an independent stable baseline.", "У WireGuard-контролей отсутствовал независимый стабильный baseline."))
	}
	if strings.Contains(state.DPI.Summary, "IPv4 censorship probes were skipped") {
		q.Limitations = append(q.Limitations, i18n.T(ctx, "Active censorship probes are currently IPv4-only for the selected interface.", "Активные пробы цензуры для выбранного интерфейса сейчас поддерживают только IPv4."))
	}

	coreControls := q.DNSHTTPSControlsMin >= 2 && q.UDPControlReliable && state.DPI.QUICProbeReliable
	switch {
	case q.InterfaceBound && q.InterfaceObserved && !q.LocalInterceptionPossible && q.ConnectivityControlOK && coreControls && q.ConsistencyRatio >= 0.90:
		q.Grade = "A"
	case q.InterfaceBound && q.ConnectivityControlOK && coreControls && q.ConsistencyRatio >= 0.80:
		q.Grade = "B"
	case q.ConnectivityControlOK && (q.DNSHTTPSControlsMin >= 1 || q.UDPControlReliable || state.DPI.QUICProbeReliable) && q.ConsistencyRatio >= 0.50:
		q.Grade = "C"
	default:
		q.Grade = "D"
	}
	return q
}

func interfaceHasIPv4(state *models.NetworkState, ifaceName string) bool {
	ifaces, _ := state.Interfaces["parsed"].(map[string][]string)
	return len(ifaces[ifaceName]) > 0
}

func (c *LinuxCollector) checkDPI(ctx context.Context, state *models.NetworkState, ifaceName, pcapOut string, socketMark *int) error {
	if ifaceName != "" && !interfaceHasIPv4(state, ifaceName) {
		state.DPI = models.DPIState{
			Interface: ifaceName, FilterLevel: models.FilterLevelNone,
			PathVerification: "interface_bound_only", EgressBound: true,
			Summary:  i18n.T(ctx, "IPv4 censorship probes were skipped because the requested interface has no IPv4 address.", "IPv4-пробы цензуры пропущены, потому что у выбранного интерфейса нет IPv4-адреса."),
			Warnings: []string{i18n.T(ctx, "The current active censorship probe manifest is IPv4-only. IPv6-only egress is not treated as a filtering failure; add an IPv6-capable probe suite before drawing DPI conclusions for this interface.", "Текущий манифест активных проб цензуры поддерживает только IPv4. IPv6-only egress не считается ошибкой фильтрации; для выводов DPI по этому интерфейсу нужен набор IPv6-проб.")},
		}
		if pcapOut != "" {
			state.DPI.Warnings = append(state.DPI.Warnings, i18n.T(ctx, "Packet capture was not started because the IPv4 active probe suite was skipped.", "Packet capture не запускался, поскольку набор активных IPv4-проб был пропущен."))
		}
		return nil
	}
	var stopCapture func() error
	if pcapOut != "" {
		stop, absPath, err := startPacketCapture(ifaceName, pcapOut, c.dpiDetector.TLSPort, c.dpiDetector.HTTPPort, c.dpiDetector.DNSPort, c.dpiDetector.WireGuardUDPPorts())
		if err != nil {
			return fmt.Errorf("packet capture: %w", err)
		}
		stopCapture = stop
		state.Metadata["pcap_path"] = absPath
		time.Sleep(150 * time.Millisecond)
	}

	dialer, egressNote := getBypassDialerWithContext(ctx, state, ifaceName, socketMark)
	resolver, resolverSource, resolverNote := buildBoundResolverWithContext(ctx, dialer, state.DNS.Resolvers, ifaceName)
	state.DPI = c.dpiDetector.Detect(ctx, dialer, resolver, resolverSource, ifaceName)
	if resolverNote != "" {
		state.DPI.Evidence = append(state.DPI.Evidence, resolverNote)
	}
	state.DPI.EgressBound = ifaceName != ""
	state.DPI.EgressNote = egressNote
	state.DPI.LocalInterceptionPossible = state.Proxy.HasRedirect || state.Proxy.HasTPROXY || state.Routing.PolicyRouting
	if ifaceName == "" {
		state.DPI.PathVerification = "host_routing"
	} else {
		state.DPI.PathVerification = "interface_bound_only"
	}
	if stopCapture != nil {
		if err := stopCapture(); err != nil {
			state.DPI.Warnings = append(state.DPI.Warnings, i18n.T(ctx, "Packet capture was requested but the native AF_PACKET capture did not stop cleanly: ", "Packet capture был запрошен, но native AF_PACKET capture завершился некорректно: ")+err.Error())
		} else {
			pcapPath := state.Metadata["pcap_path"]
			state.DPI.Evidence = append(state.DPI.Evidence, i18n.T(ctx, "Raw packet capture saved to ", "Raw packet capture сохранён в ")+pcapPath+i18n.T(ctx, " for independent packet-level analysis.", " для независимого анализа на уровне пакетов."))
			if analysis, err := detection.AnalyzePCAPWithMetadata(pcapPath, c.dpiDetector.ProbeFlows(), c.dpiDetector.ProbeIntents()); err != nil {
				state.DPI.Warnings = append(state.DPI.Warnings, i18n.T(ctx, "PCAP was captured but the built-in analyzer could not parse it: ", "PCAP сохранён, но встроенный анализатор не смог его разобрать: ")+err.Error())
			} else {
				state.DPI.PCAP = &analysis
				correlatedPackets := analysis.CorrelatedResets + analysis.CorrelatedUDP
				if correlatedPackets > 0 {
					state.DPI.EgressCaptureObserved = true
					state.DPI.PathVerification = "interface_observed"
					state.DPI.Evidence = append(state.DPI.Evidence, i18n.Tf(ctx, "AF_PACKET capture uniquely correlated %d packet observation(s) to runtime diagnostic probes on interface %s (%d RST, %d UDP). This confirms probe visibility on the interface, not absence of local TPROXY/policy processing.", "AF_PACKET capture однозначно сопоставил %d пакетных наблюдений с runtime-пробами на интерфейсе %s (%d RST, %d UDP). Это подтверждает видимость проб на интерфейсе, но не отсутствие локальной обработки TPROXY/policy routing.", correlatedPackets, ifaceName, analysis.CorrelatedResets, analysis.CorrelatedUDP))
				} else if analysis.PacketsParsed > 0 {
					state.DPI.Warnings = append(state.DPI.Warnings, i18n.Tf(ctx, "AF_PACKET captured %d packet(s) on %s but none could be uniquely correlated to runtime probes; interface observation is therefore not promoted beyond socket binding.", "AF_PACKET захватил %d пакетов на %s, но ни один нельзя однозначно сопоставить с runtime-пробами; поэтому подтверждение интерфейса не повышается выше socket binding.", analysis.PacketsParsed, ifaceName))
				}
				if analysis.ResetCount > 0 {
					state.DPI.Evidence = append(state.DPI.Evidence, i18n.Tf(ctx, "Packet capture contains %d TCP RST packet(s) in total; resets from closed probe ports and client-side aborts remain ordinary transport observations.", "Packet capture содержит всего %d TCP RST; reset от закрытых портов проб и client-side abort остаются обычными транспортными наблюдениями.", analysis.ResetCount))
				}
				tlsResetCount := countCorrelatedResetEventsFromPort(analysis.ResetEvents, uint16(c.dpiDetector.TLSPort))
				if tlsResetCount > 0 {
					state.DPI.RawResetObserved = true
					state.DPI.RawResetServerPort = c.dpiDetector.TLSPort
					state.DPI.RawResetCount = tlsResetCount
					state.DPI.Evidence = append(state.DPI.Evidence, i18n.Tf(ctx, "Packet capture contains %d source-port-%d TCP RST packet(s) uniquely correlated to registered diagnostic flows. The owning probe is known, but reset origin remains unattributed.", "Packet capture содержит %d TCP RST с source-port-%d, однозначно сопоставленных с зарегистрированными диагностическими потоками. Проба-владелец известна, но источник reset остаётся неатрибутированным.", tlsResetCount, c.dpiDetector.TLSPort))
				}
				if analysis.TTLAnomalyCount > 0 {
					state.DPI.Evidence = append(state.DPI.Evidence, i18n.Tf(ctx, "%d captured RST packet(s) have TTL values that differ by at least 5 from same-endpoint non-RST baseline packets. This is an anomaly, not proof of injection.", "У %d захваченных RST значение TTL отличается минимум на 5 от baseline non-RST пакетов того же endpoint. Это аномалия, а не доказательство инъекции.", analysis.TTLAnomalyCount))
				}
			}
		}
	}
	if state.DPI.LocalInterceptionPossible {
		state.DPI.Warnings = append(state.DPI.Warnings, i18n.T(ctx, "Local transparent-proxy and/or policy-routing state is present. Interface binding", "Присутствует локальный transparent-proxy и/или policy-routing. Привязка к интерфейсу")+captureQualifierWithContext(ctx, state.DPI.EgressCaptureObserved)+i18n.T(ctx, " does not prove that local interception was bypassed, so ISP/TSPU attribution remains limited.", " не доказывает обход локального перехвата, поэтому атрибуция провайдеру/ТСПУ остаётся ограниченной."))
	}
	return nil
}

func countCorrelatedResetEventsFromPort(events []models.TCPResetEvidence, port uint16) int {
	count := 0
	for _, event := range events {
		if event.SrcPort == port && event.FlowMatch == "exact_4tuple_time" {
			count++
		}
	}
	return count
}

func captureQualifier(observed bool) string {
	return captureQualifierWithContext(context.Background(), observed)
}

func captureQualifierWithContext(ctx context.Context, observed bool) string {
	if observed {
		return i18n.T(ctx, " plus AF_PACKET observation on the selected interface", " плюс наблюдение AF_PACKET на выбранном интерфейсе")
	}
	return ""
}

// getBypassDialer binds sockets to the requested interface. SO_MARK is only used when an
// explicit fwmark->main rule is discovered; there is no universal safe fallback mark.
func getBypassDialer(state *models.NetworkState, ifaceName string, explicitMark *int) (*net.Dialer, string) {
	return getBypassDialerWithContext(context.Background(), state, ifaceName, explicitMark)
}

func getBypassDialerWithContext(ctx context.Context, state *models.NetworkState, ifaceName string, explicitMark *int) (*net.Dialer, string) {
	candidateMark, candidateFound := findMainTableBypassMark(state.Routing.Rules)

	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, raw syscall.RawConn) error {
			var optErr error
			controlErr := raw.Control(func(fd uintptr) {
				if ifaceName != "" {
					if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifaceName); err != nil {
						optErr = fmt.Errorf("SO_BINDTODEVICE(%s) failed: %w", ifaceName, err)
						return
					}
				}
				if explicitMark != nil {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, *explicitMark); err != nil {
						optErr = fmt.Errorf("SO_MARK(%#x) failed: %w", *explicitMark, err)
					}
				}
			})
			if controlErr != nil {
				return controlErr
			}
			return optErr
		},
	}

	var parts []string
	if ifaceName != "" {
		parts = append(parts, i18n.Tf(ctx, "sockets are bound to interface %q with SO_BINDTODEVICE", "сокеты привязаны к интерфейсу %q через SO_BINDTODEVICE", ifaceName))
	} else {
		parts = append(parts, i18n.T(ctx, "no explicit interface was requested; sockets use host routing policy", "явный интерфейс не запрошен; сокеты используют политику маршрутизации хоста"))
	}
	if explicitMark != nil {
		parts = append(parts, i18n.Tf(ctx, "explicit socket mark %#x is applied by user request", "явная socket mark %#x применяется по запросу пользователя", *explicitMark))
	} else if candidateFound {
		parts = append(parts, i18n.Tf(ctx, "candidate fwmark %#x -> main exists but is NOT auto-applied; use --socket-mark %#x only if that mark is known to bypass local interception", "найден candidate fwmark %#x -> main, но он НЕ применяется автоматически; используйте --socket-mark %#x только если известно, что эта метка обходит локальный перехват", candidateMark, candidateMark))
	} else {
		parts = append(parts, i18n.T(ctx, "no socket mark is applied", "socket mark не применяется"))
	}
	return dialer, strings.Join(parts, "; ") + "."
}

func buildBoundResolver(dialer *net.Dialer, configured []string, ifaceName string) (*net.Resolver, string, string) {
	return buildBoundResolverWithContext(context.Background(), dialer, configured, ifaceName)
}

func buildBoundResolverWithContext(ctx context.Context, dialer *net.Dialer, configured []string, ifaceName string) (*net.Resolver, string, string) {
	if ifaceName == "" {
		return net.DefaultResolver, "system_dns", i18n.T(ctx, "Direct-domain resolution uses the system resolver because no explicit egress interface was requested.", "Разрешение direct-domain использует системный резолвер, поскольку явный egress-интерфейс не указан.")
	}
	for _, raw := range configured {
		host := raw
		if i := strings.LastIndex(host, "%"); i >= 0 {
			host = host[:i]
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() || ip.To4() == nil {
			continue
		}
		server := net.JoinHostPort(ip.String(), "53")
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				transport := "udp4"
				if strings.HasPrefix(network, "tcp") {
					transport = "tcp4"
				}
				return dialer.DialContext(ctx, transport, server)
			},
		}
		return resolver, "bound_dns", i18n.Tf(ctx, "Direct-domain IPv4 resolution is pinned to configured resolver %s through the same bound egress socket policy.", "IPv4-разрешение direct-domain закреплено за настроенным резолвером %s через ту же socket policy привязанного egress.", server)
	}
	return net.DefaultResolver, "system_dns", i18n.T(ctx, "No non-loopback IPv4 nameserver was available for interface-bound resolution; direct-domain resolution falls back to the system resolver. Use resolve:false in the probe manifest to eliminate this ambiguity.", "Для разрешения, привязанного к интерфейсу, не найден non-loopback IPv4 nameserver; direct-domain использует системный резолвер. Чтобы убрать эту неоднозначность, задайте resolve:false в манифесте проб.")
}

func findMainTableBypassMark(rules []string) (int, bool) {
	for _, rule := range rules {
		if !strings.Contains(rule, "fwmark") || !strings.Contains(rule, "lookup main") {
			continue
		}
		parts := strings.Fields(rule)
		for i, part := range parts {
			if part != "fwmark" || i+1 >= len(parts) {
				continue
			}
			raw := strings.SplitN(parts[i+1], "/", 2)[0]
			value, err := strconv.ParseUint(raw, 0, 32)
			if err == nil && value != 0 {
				return int(value), true
			}
		}
	}
	return 0, false
}

func (c *LinuxCollector) collectListeningPorts(ctx context.Context, state *models.NetworkState) {
	if output, err := c.runCommand(ctx, "ss", "-tulpn"); err == nil {
		state.Metadata["ss_output"] = output
	}
}

func (c *LinuxCollector) collectRoutingRules(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "ip", "rule", "show")
	if err != nil {
		return
	}
	state.Metadata["ip_rules"] = output
	state.Routing.Rules = nil
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) != "" {
			state.Routing.Rules = append(state.Routing.Rules, line)
		}
	}
	state.Routing.PolicyRouting = hasNonDefaultIPRule(state.Routing.Rules)
}

func hasNonDefaultIPRule(rules []string) bool {
	for _, rule := range rules {
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(rule)))
		if len(fields) == 0 {
			continue
		}
		if strings.HasSuffix(fields[0], ":") {
			fields = fields[1:]
		}
		stock := len(fields) == 4 && fields[0] == "from" && fields[1] == "all" &&
			(fields[2] == "lookup" || fields[2] == "table") &&
			(fields[3] == "local" || fields[3] == "main" || fields[3] == "default")
		if stock {
			continue
		}
		return true
	}
	return false
}

func (c *LinuxCollector) collectAdvancedRoutes(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "ip", "route", "show", "table", "all")
	if err != nil {
		return
	}
	state.Metadata["ip_route_all"] = output
	seenIDs := make(map[int]bool)
	seenNames := make(map[string]bool)
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Fields(line)
		for i, part := range parts {
			if part != "table" || i+1 >= len(parts) {
				continue
			}
			table := parts[i+1]
			if tableID, err := strconv.Atoi(table); err == nil {
				if tableID != 0 && !seenIDs[tableID] {
					seenIDs[tableID] = true
					state.Routing.CustomTables = append(state.Routing.CustomTables, tableID)
				}
				continue
			}
			lower := strings.ToLower(table)
			if lower == "local" || lower == "main" || lower == "default" || lower == "unspec" {
				continue
			}
			if !seenNames[table] {
				seenNames[table] = true
				state.Routing.CustomTableNames = append(state.Routing.CustomTableNames, table)
			}
		}
	}
	sort.Ints(state.Routing.CustomTables)
	sort.Strings(state.Routing.CustomTableNames)
}

func (c *LinuxCollector) collectSysctl(ctx context.Context, state *models.NetworkState) {
	if output, err := c.runCommand(ctx, "sysctl", "-n", "net.ipv4.ip_forward"); err == nil {
		state.System.IPForward = strings.TrimSpace(output) == "1"
	}
}

func (c *LinuxCollector) collectConntrack(ctx context.Context, state *models.NetworkState) {
	countStr, err1 := c.runCommand(ctx, "cat", "/proc/sys/net/netfilter/nf_conntrack_count")
	maxStr, err2 := c.runCommand(ctx, "cat", "/proc/sys/net/netfilter/nf_conntrack_max")
	if err1 != nil || err2 != nil {
		return
	}
	var count, max float64
	fmt.Sscanf(countStr, "%f", &count)
	fmt.Sscanf(maxStr, "%f", &max)
	if max > 0 {
		state.System.ConntrackUsage = count / max
		state.System.ConntrackMax = int(max)
		state.System.ConntrackCount = int(count)
	}
}

func (c *LinuxCollector) collectAdvancedIptables(ctx context.Context, state *models.NetworkState) {
	tables := []string{"nat", "mangle", "filter"}
	for _, table := range tables {
		output, err := c.runCommand(ctx, "iptables", "-t", table, "-S")
		if err != nil {
			continue
		}
		state.Firewall.Enabled = true
		state.Metadata[table+"_table"] = output
		var filtered []string
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			filtered = append(filtered, line)
			applyIptablesRule(state, line)
		}
		state.Firewall.TableRules[table] = filtered
		if table == "filter" {
			state.Firewall.Rules = append(state.Firewall.Rules, filtered...)
		}
	}
}

func applyIptablesRule(state *models.NetworkState, line string) {
	upper := strings.ToUpper(strings.TrimSpace(line))
	if strings.Contains(upper, "-J REDIRECT") {
		state.Proxy.HasRedirect = true
		state.Firewall.HasRedirects = true
	}
	if strings.Contains(upper, "-J TPROXY") {
		state.Proxy.HasTPROXY = true
		state.Firewall.HasTProxy = true
	}
	isDropOrReject := strings.Contains(upper, " DROP") || strings.Contains(upper, " REJECT")
	if isDropOrReject {
		state.Firewall.HasDropRules = true
	}
	if (strings.HasPrefix(upper, "-A OUTPUT") || strings.HasPrefix(upper, "-P OUTPUT")) && isDropOrReject {
		state.Firewall.HasOutputDrop = true
		state.Firewall.Policy = strings.TrimSpace(line)
	}
}

func (c *LinuxCollector) collectAdvancedNftables(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "nft", "list", "ruleset")
	if err != nil || strings.TrimSpace(output) == "" {
		return
	}
	state.Firewall.Enabled = true
	state.Metadata["nft_ruleset"] = output
	var filtered []string
	inOutputChain := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		filtered = append(filtered, line)
		inOutputChain = applyNftRule(state, line, inOutputChain)
		state.Firewall.Rules = append(state.Firewall.Rules, line)
	}
	state.Firewall.TableRules["nftables"] = filtered
}

func applyNftRule(state *models.NetworkState, line string, inOutputChain bool) bool {
	trimmed := strings.TrimSpace(line)
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "hook output") {
		inOutputChain = true
	}
	if strings.Contains(lower, "redirect") {
		state.Proxy.HasRedirect = true
		state.Firewall.HasRedirects = true
	}
	if strings.Contains(lower, "tproxy") {
		state.Proxy.HasTPROXY = true
		state.Firewall.HasTProxy = true
	}
	isDropOrReject := strings.Contains(lower, " drop") || strings.HasSuffix(lower, "drop") || strings.Contains(lower, " reject") || strings.HasSuffix(lower, "reject")
	if isDropOrReject {
		state.Firewall.HasDropRules = true
		if inOutputChain {
			state.Firewall.HasOutputDrop = true
			state.Firewall.Policy = trimmed
		}
	}
	if strings.HasPrefix(trimmed, "}") {
		inOutputChain = false
	}
	return inOutputChain
}

func (c *LinuxCollector) detectProxyAndVPN(ctx context.Context, state *models.NetworkState) {
	for _, dns := range state.DNS.Resolvers {
		if strings.HasPrefix(dns, "127.") || dns == "::1" {
			state.DNS.IsLocalResolver = true
			break
		}
	}
}

func (c *LinuxCollector) runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to run %s: %w", name, err)
	}
	return string(output), nil
}

func (c *LinuxCollector) parseIPLinkUp(output string) map[string]bool {
	states := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		raw := scanner.Text()
		if strings.HasPrefix(raw, " ") {
			continue
		}
		line := strings.TrimSpace(raw)
		if !strings.Contains(line, ": ") {
			continue
		}
		parts := strings.SplitN(line, ": ", 3)
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[1])
		if idx := strings.Index(name, "@"); idx >= 0 {
			name = name[:idx]
		}
		flagsStart, flagsEnd := strings.Index(line, "<"), strings.Index(line, ">")
		up := false
		if flagsStart >= 0 && flagsEnd > flagsStart {
			for _, flag := range strings.Split(line[flagsStart+1:flagsEnd], ",") {
				if flag == "UP" {
					up = true
					break
				}
			}
		}
		states[name] = up
	}
	return states
}

func (c *LinuxCollector) parseIPAddr(output string) map[string][]string {
	return parseInterfaceAddresses(output, "inet")
}

func (c *LinuxCollector) parseIPv6Addr(output string) map[string][]string {
	return parseInterfaceAddresses(output, "inet6")
}

func parseInterfaceAddresses(output, family string) map[string][]string {
	ifaces := make(map[string][]string)
	var currentIface string
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(raw, " ") && strings.Contains(line, ": ") {
			parts := strings.SplitN(line, ": ", 3)
			if len(parts) > 1 {
				currentIface = strings.TrimSpace(parts[1])
				if idx := strings.Index(currentIface, "@"); idx != -1 {
					currentIface = currentIface[:idx]
				}
			}
			continue
		}
		if currentIface == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != family {
			continue
		}
		ifaces[currentIface] = append(ifaces[currentIface], fields[1])
	}
	return ifaces
}

func (c *LinuxCollector) parseIPRoute(output string) []interface{} {
	var routes []interface{}
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) != "" {
			routes = append(routes, line)
		}
	}
	return routes
}

func (c *LinuxCollector) parseResolvConf(path string) models.DNSConfiguration {
	dns := models.DNSConfiguration{
		Resolvers: []string{},
		Search:    []string{},
		Servers:   []string{},
		Options:   make(map[string]interface{}),
	}
	file, err := os.Open(path)
	if err != nil {
		dns.Options["read_error"] = err.Error()
		return dns
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			dns.Resolvers = append(dns.Resolvers, fields[1])
			dns.Servers = append(dns.Servers, fields[1])
		case "search", "domain":
			dns.Search = append(dns.Search, fields[1:]...)
		case "options":
			dns.Options["raw"] = strings.Join(fields[1:], " ")
		}
	}
	if err := scanner.Err(); err != nil {
		dns.Options["read_error"] = err.Error()
	}
	return dns
}

func (c *LinuxCollector) checkSelectedEgressConnectivity(ctx context.Context, state *models.NetworkState, ifaceName string, socketMark *int) {
	if ifaceName == "" {
		return
	}
	state.Connectivity.SelectedEgressTested = true
	if state.Connectivity.Extra == nil {
		state.Connectivity.Extra = make(map[string]interface{})
	}

	dialer, _ := getBypassDialer(state, ifaceName, socketMark)
	var targets []struct{ network, address string }
	if interfaceHasIPv4(state, ifaceName) {
		targets = append(targets, struct{ network, address string }{"tcp4", "1.1.1.1:443"}, struct{ network, address string }{"tcp4", "8.8.8.8:443"})
	}
	if ifaces6, ok := state.Interfaces["parsed_ipv6"].(map[string][]string); ok && len(ifaces6[ifaceName]) > 0 {
		targets = append(targets, struct{ network, address string }{"tcp6", "[2606:4700:4700::1111]:443"}, struct{ network, address string }{"tcp6", "[2001:4860:4860::8888]:443"})
	}
	for _, target := range targets {
		attemptCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		start := time.Now()
		conn, err := dialer.DialContext(attemptCtx, target.network, target.address)
		cancel()
		key := "selected_egress_tcp:" + target.address
		if err == nil {
			state.Connectivity.SelectedEgressOnline = true
			state.Connectivity.Latencies[key] = time.Since(start)
			_ = conn.Close()
		} else {
			state.Connectivity.Extra[key+":error"] = err.Error()
		}
	}

	resolver, source, note := buildBoundResolver(dialer, state.DNS.Resolvers, ifaceName)
	dnsCtx, cancelDNS := context.WithTimeout(ctx, 2*time.Second)
	ips, err := resolver.LookupIP(dnsCtx, "ip4", "example.com")
	cancelDNS()
	state.Connectivity.Extra["selected_egress_dns_source"] = source
	state.Connectivity.Extra["selected_egress_dns_note"] = note
	if err == nil && len(ips) > 0 {
		state.Connectivity.SelectedEgressDNS = true
		state.Connectivity.Extra["selected_egress_dns_example_ip"] = ips[0].String()
	} else if err != nil {
		state.Connectivity.Extra["selected_egress_dns_error"] = err.Error()
	}
}

func (c *LinuxCollector) checkConnectivity(ctx context.Context) models.ConnectivityStatus {
	result := models.ConnectivityStatus{
		Latencies: make(map[string]time.Duration),
		Extra:     make(map[string]interface{}),
	}

	pingTargets := []struct{ family, target string }{
		{"ipv4", "1.1.1.1"}, {"ipv4", "8.8.8.8"},
		{"ipv6", "2606:4700:4700::1111"}, {"ipv6", "2001:4860:4860::8888"},
	}
	for _, control := range pingTargets {
		start := time.Now()
		cmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", control.target)
		if err := cmd.Run(); err == nil {
			result.IsOnline = true
			result.Latencies["icmp:"+control.family+":"+control.target] = time.Since(start)
		}
	}

	// ICMP can be filtered. Try both IP families independently before declaring the host offline.
	if !result.IsOnline {
		for _, target := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
			tcpCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			start := time.Now()
			conn, err := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(tcpCtx, "tcp", target)
			cancel()
			if err == nil {
				result.IsOnline = true
				result.Latencies["tcp:"+target] = time.Since(start)
				_ = conn.Close()
				break
			}
			result.Extra["tcp_fallback_error:"+target] = err.Error()
		}
	}

	dnsCtx, cancelDNS := context.WithTimeout(ctx, 2*time.Second)
	defer cancelDNS()
	if ips, err := net.DefaultResolver.LookupHost(dnsCtx, "example.com"); err == nil && len(ips) > 0 {
		result.DNSWorks = true
		result.Extra["dns_example_ip"] = ips[0]
	} else if err != nil {
		result.Extra["dns_error"] = err.Error()
	}
	return result
}
