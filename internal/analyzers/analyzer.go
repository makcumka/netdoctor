package analyzers

import (
	"context"
	"fmt"
	"strings"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/pkg/models"
)

type DiagnosticAnalyzer struct {
	proxyDetector *detection.ProxyDetector
	vpnDetector   *detection.VPNDetector
}

func NewDiagnosticAnalyzer() *DiagnosticAnalyzer {
	return &DiagnosticAnalyzer{proxyDetector: detection.NewProxyDetector(), vpnDetector: detection.NewVPNDetector()}
}

func (a *DiagnosticAnalyzer) Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult {
	results := []models.CheckResult{}
	state.Proxy = a.proxyDetector.Detect(state)
	state.VPN = a.vpnDetector.Detect(state)

	if state.Routing.PolicyRouting {
		results = append(results, models.CheckResult{ID: "POLICY_ROUTING_ACTIVE", Name: "Policy Routing", Status: models.StatusWarn, Message: "Advanced policy routing (ip rule) is active; direct-probe paths require extra care.", Severity: 1})
	}

	if state.System.ConntrackMax > 0 {
		usage := float64(state.System.ConntrackCount) / float64(state.System.ConntrackMax)
		if usage > 0.9 {
			results = append(results, models.CheckResult{ID: "CONNTRACK_EXHAUSTED", Name: "System State", Status: models.StatusError, Message: fmt.Sprintf("Conntrack table near capacity (%.1f%% used).", usage*100), Severity: 4})
		}
	}

	if state.Proxy.HasRedirect || state.Proxy.HasTPROXY {
		results = append(results, models.CheckResult{ID: "PROXY_INTERCEPTION", Name: "Traffic Interception", Status: models.StatusWarn, Message: fmt.Sprintf("Transparent redirection/TPROXY rules detected%s.", proxySuffix(state.Proxy.SuspectedProxy)), Severity: 2})
	} else if state.Proxy.SuspectedProxy != "none" && state.Proxy.SuspectedProxy != "" {
		results = append(results, models.CheckResult{ID: "PROXY_PROCESS", Name: "Proxy Process", Status: models.StatusWarn, Message: fmt.Sprintf("Proxy process/listener detected: %s. This alone does not prove netdoctor traffic is intercepted.", state.Proxy.SuspectedProxy), Severity: 1})
	}

	if state.VPN.IsActive {
		info := []string{}
		if len(state.VPN.Interfaces) > 0 {
			info = append(info, "interfaces: "+strings.Join(state.VPN.Interfaces, ", "))
		}
		if len(state.VPN.Daemons) > 0 {
			info = append(info, "daemons: "+strings.Join(state.VPN.Daemons, ", "))
		}
		results = append(results, models.CheckResult{Name: "VPN Status", Status: models.StatusOK, Message: fmt.Sprintf("VPN/TUN active [%s] (Mode: %s).", strings.Join(info, " | "), state.VPN.Mode), Severity: 0})
	}

	if state.System.IPForward {
		results = append(results, models.CheckResult{Name: "IP Forwarding", Status: models.StatusWarn, Message: "IP forwarding is enabled (net.ipv4.ip_forward=1).", Severity: 1})
	}

	ifaces4, _ := state.Interfaces["parsed"].(map[string][]string)
	ifaces6, _ := state.Interfaces["parsed_ipv6"].(map[string][]string)
	linkUp, haveLinkState := state.Interfaces["link_up"].(map[string]bool)
	interfaceNames := make(map[string]bool)
	for name := range ifaces4 {
		interfaceNames[name] = true
	}
	for name := range ifaces6 {
		interfaceNames[name] = true
	}
	for name := range linkUp {
		interfaceNames[name] = true
	}

	hasUpIface := false
	for name := range interfaceNames {
		if name == "lo" {
			continue
		}
		v4, v6 := ifaces4[name], ifaces6[name]
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		up := true // compatibility fallback for synthetic states without link flags
		if haveLinkState {
			up = linkUp[name]
		}
		addrSummary := []string{}
		if len(v4) > 0 {
			addrSummary = append(addrSummary, "IPv4="+v4[0])
		}
		if len(v6) > 0 {
			addrSummary = append(addrSummary, "IPv6="+v6[0])
		}
		if !up {
			results = append(results, models.CheckResult{Name: "Interface Stack", Status: models.StatusWarn, Message: fmt.Sprintf("Interface %s has %s but link UP flag is not set.", name, strings.Join(addrSummary, ", ")), Severity: 1})
			continue
		}
		hasUpIface = true
		results = append(results, models.CheckResult{Name: "Interface Stack", Status: models.StatusOK, Message: fmt.Sprintf("Interface %s is UP with %s", name, strings.Join(addrSummary, ", ")), Severity: 0})
	}
	if !hasUpIface {
		results = append(results, models.CheckResult{Name: "Interface Stack", Status: models.StatusError, Message: "No UP non-loopback interface with IPv4 or IPv6 address was found.", Severity: 3})
	}

	hasIPv4Default := false
	ipv4DefaultCount := 0
	ipv4Gateway := ""
	for _, raw := range state.Routes {
		route, _ := raw.(string)
		if !strings.HasPrefix(strings.TrimSpace(route), "default ") {
			continue
		}
		hasIPv4Default = true
		ipv4DefaultCount++
		fields := strings.Fields(route)
		for i, field := range fields {
			if field == "via" && i+1 < len(fields) {
				ipv4Gateway = fields[i+1]
			}
		}
	}

	hasIPv6Default := false
	ipv6DefaultCount := 0
	ipv6Gateway := ""
	for _, route := range strings.Split(state.Metadata["ip6_route"], "\n") {
		if !strings.HasPrefix(strings.TrimSpace(route), "default ") {
			continue
		}
		hasIPv6Default = true
		ipv6DefaultCount++
		fields := strings.Fields(route)
		for i, field := range fields {
			if field == "via" && i+1 < len(fields) {
				ipv6Gateway = fields[i+1]
			}
		}
	}

	if hasIPv4Default || hasIPv6Default {
		parts := []string{}
		if hasIPv4Default {
			msg := "IPv4 default route"
			if ipv4Gateway != "" {
				msg += " via " + ipv4Gateway
			}
			parts = append(parts, msg)
		}
		if hasIPv6Default {
			msg := "IPv6 default route"
			if ipv6Gateway != "" {
				msg += " via " + ipv6Gateway
			}
			parts = append(parts, msg)
		}
		results = append(results, models.CheckResult{Name: "Routing Table", Status: models.StatusOK, Message: strings.Join(parts, "; "), Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "NO_DEFAULT_ROUTE", Name: "Routing Table", Status: models.StatusError, Message: "No IPv4 or IPv6 default route detected in the main routing tables.", Severity: 4})
	}
	if ipv4DefaultCount > 1 {
		results = append(results, models.CheckResult{ID: "MULTIPLE_DEFAULT_ROUTES", Name: "Route Conflict", Status: models.StatusWarn, Message: fmt.Sprintf("Detected %d IPv4 main-table default routes; metrics/policy should be checked.", ipv4DefaultCount), Severity: 1})
	}
	if ipv6DefaultCount > 1 {
		results = append(results, models.CheckResult{ID: "MULTIPLE_DEFAULT_ROUTES", Name: "Route Conflict", Status: models.StatusWarn, Message: fmt.Sprintf("Detected %d IPv6 main-table default routes; metrics/policy should be checked.", ipv6DefaultCount), Severity: 1})
	}

	if state.Connectivity.IsOnline {
		results = append(results, models.CheckResult{ID: "INTERNET_UP", Name: "Host Internet Access", Status: models.StatusOK, Message: "Host-level internet connectivity was measured using the default system routing policy; this is separate from interface-bound censorship probes.", Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "INTERNET_DOWN", Name: "Host Internet Access", Status: models.StatusError, Message: "Host-level connectivity controls failed on the default system routing policy.", Details: state.Connectivity.Extra, Severity: 4})
	}

	if state.Firewall.HasOutputDrop {
		results = append(results, models.CheckResult{ID: "FIREWALL_OUTPUT_DROP", Name: "Firewall", Status: models.StatusWarn, Message: "Local OUTPUT drop/reject rules were detected and may affect remote-probe interpretation.", Severity: 2})
	} else if state.Firewall.HasDropRules {
		results = append(results, models.CheckResult{Name: "Firewall", Status: models.StatusOK, Message: "Local filtering rules exist, but no OUTPUT drop/reject rule was positively identified.", Severity: 0})
	}

	if len(state.DNS.Resolvers) == 0 {
		results = append(results, models.CheckResult{ID: "DNS_MISSING", Name: "DNS Service", Status: models.StatusError, Message: "No nameserver entries were read from /etc/resolv.conf.", Severity: 4})
	} else if state.Connectivity.DNSWorks {
		results = append(results, models.CheckResult{ID: "DNS_STATUS", Name: "DNS Service", Status: models.StatusOK, Message: fmt.Sprintf("Configured resolvers: %v; system DNS resolution succeeded.", state.DNS.Resolvers), Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "DNS_STATUS", Name: "DNS Service", Status: models.StatusError, Message: fmt.Sprintf("Configured resolvers: %v, but a system DNS lookup failed.", state.DNS.Resolvers), Details: state.Connectivity.Extra, Severity: 3})
	}

	dpiSignal := false
	if state.DPI.DNSAnswerInterference {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_DNS_ANSWER_INTERFERENCE", Name: "DNS Answer Interference", Status: models.StatusError, Message: fmt.Sprintf("Plaintext DNS for multiple suspected domains across independent service families converged to %s while two HTTPS DNS controls returned different A records. Scope=%s. Affected domains are excluded from L3/L7 inference.", state.DPI.DNSInterferenceIP, state.DPI.DNSInterferenceScope), Severity: 4})
	}
	if state.DPI.SelectiveIPFiltering {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_SELECTIVE_IP_FILTERING", Name: "Selective IP Reachability", Status: models.StatusWarn, Message: "Multiple suspected targets failed before TLS while multiple controls completed TCP/TLS. This is consistent with selective IP/prefix filtering, but does not locate the filter.", Severity: 3})
	}
	if state.DPI.ContextualTLSInterference {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_CONTEXTUAL_TLS", Name: "Destination-Context TLS", Status: models.StatusWarn, Message: "Several suspected services repeatedly reach TCP but fail during TLS, while controls succeed and the same suspected SNIs complete TLS on alternate destination IPs. This is consistent with destination-context DPI/filtering or another destination-specific TLS-path issue, not a global SNI-only blacklist.", Severity: 3})
	}
	if state.DPI.L4UDPRestricted {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_UDP53_IMPAIRMENT", Name: "UDP/53 Differential", Status: models.StatusWarn, Message: "Protocol-valid DNS over UDP/53 failed on both controls while DNS over TCP/53 succeeded. This supports UDP/53-specific path impairment on the tested controls.", Severity: 3})
	}
	if state.DPI.QUICRestricted {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_QUIC_IMPAIRMENT", Name: "HTTP/3 QUIC Differential", Status: models.StatusWarn, Message: "Protocol-valid HTTP/3 over QUIC failed at transport level on at least two independent domain/IP controls while HTTPS/TCP to the same endpoints succeeded 3/3. This is consistent with UDP/443 QUIC-path impairment, not blanket UDP blocking.", Severity: 3})
	}
	if state.DPI.WireGuardHandshakeImpairment {
		results = append(results, models.CheckResult{ID: "WIREGUARD_HANDSHAKE_DIFFERENTIAL", Name: "WireGuard Handshake Differential", Status: models.StatusWarn, Message: "Authenticated WireGuard handshakes received no response on at least two independent controls while same-IP HTTPS/TCP baselines succeeded. This may be path/protocol impairment, but responder failure or misconfiguration remains possible without server-side health evidence.", Severity: 2})
	}
	if state.DPI.SNIBlocking {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_SNI_DIFFERENTIAL", Name: "SNI-Dependent TLS", Status: models.StatusError, Message: "Same-destination control SNIs succeeded while multiple suspected SNIs repeatedly reset/timed out on at least two targets. This is strong evidence of SNI-dependent TLS interference.", Severity: 3})
	}
	if state.DPI.InconsistentSNI {
		results = append(results, models.CheckResult{ID: "DPI_SNI_INCONSISTENT", Name: "SNI Inconsistency", Status: models.StatusWarn, Message: "The same SNI produced different outcomes across destination IPs; destination context matters and a global SNI-only blacklist is not an adequate model.", Severity: 2})
	}
	if state.DPI.RawResetObserved {
		results = append(results, models.CheckResult{ID: "RAW_TCP_RESET", Name: "TCP Reset Observation", Status: models.StatusWarn, Message: "One or more server-side TLS-port TCP resets were observed in packet capture. They are TLS-path observations; reset origin is not attributed.", Severity: 1})
	}
	if !dpiSignal && !state.DPI.WireGuardHandshakeImpairment {
		results = append(results, models.CheckResult{Name: "DPI Restrictions", Status: models.StatusOK, Message: "No censorship mechanism was proven by the current differential tests. Raw endpoint failures may still be present.", Severity: 0})
	}

	return results
}

func proxySuffix(name string) string {
	if name == "" || name == "none" {
		return ""
	}
	return " (process: " + name + ")"
}
