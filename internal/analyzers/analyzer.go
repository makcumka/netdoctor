package analyzers

import (
	"context"
	"fmt"
	"strings"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/pkg/models"
)

// DiagnosticAnalyzer runs a suite of checks against the captured network state.
type DiagnosticAnalyzer struct {
	proxyDetector *detection.ProxyDetector
	vpnDetector   *detection.VPNDetector
}

func NewDiagnosticAnalyzer() *DiagnosticAnalyzer {
	return &DiagnosticAnalyzer{
		proxyDetector: detection.NewProxyDetector(),
		vpnDetector:   detection.NewVPNDetector(),
	}
}

// Analyze performs diagnostic checks and returns a list of results.
func (a *DiagnosticAnalyzer) Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult {
	results := []models.CheckResult{}

	// Step 0: Advanced Detection
	state.Proxy = a.proxyDetector.Detect(state)
	state.VPN = a.vpnDetector.Detect(state)

	// Step 1: Policy Routing Check
	if len(state.Routing.Rules) > 0 {
		hasCustomTable := false
		for _, rule := range state.Routing.Rules {
			if strings.Contains(rule, "lookup") && !strings.Contains(rule, "lookup main") && !strings.Contains(rule, "lookup local") && !strings.Contains(rule, "lookup default") {
				hasCustomTable = true
				break
			}
		}
		if hasCustomTable {
			results = append(results, models.CheckResult{
				ID:       "POLICY_ROUTING_ACTIVE",
				Name:     "Policy Routing",
				Status:   models.StatusWarn,
				Message:  "Advanced policy routing (ip rule) detected with custom tables.",
				Severity: 1,
			})
		}
	}

	// Conntrack check
	if state.System.ConntrackMax > 0 {
		usage := float64(state.System.ConntrackCount) / float64(state.System.ConntrackMax)
		if usage > 0.9 {
			results = append(results, models.CheckResult{
				ID:       "CONNTRACK_EXHAUSTED",
				Name:     "System State",
				Status:   models.StatusError,
				Message:  fmt.Sprintf("Conntrack table near capacity (%.1f%% used).", usage*100),
				Severity: 4,
			})
		}
	}

	if state.Proxy.SuspectedProxy != "none" {
		results = append(results, models.CheckResult{
			Name:     "Traffic Interception",
			Status:   models.StatusWarn,
			Message:  fmt.Sprintf("Traffic interception detected: %s", state.Proxy.SuspectedProxy),
			Severity: 2,
		})
	}

	if state.VPN.IsActive {
		mode := "Split"
		if state.VPN.DefaultRouteViaVPN {
			mode = "Full"
		}

		info := []string{}
		if len(state.VPN.Interfaces) > 0 {
			info = append(info, fmt.Sprintf("interfaces: %s", strings.Join(state.VPN.Interfaces, ", ")))
		}
		if len(state.VPN.Daemons) > 0 {
			info = append(info, fmt.Sprintf("daemons: %s", strings.Join(state.VPN.Daemons, ", ")))
		}

		details := "Unknown"
		if len(info) > 0 {
			details = strings.Join(info, " | ")
		}

		results = append(results, models.CheckResult{
			Name:     "VPN Status",
			Status:   models.StatusOK,
			Message:  fmt.Sprintf("VPN Active [%s] (Mode: %s Tunnel).", details, mode),
			Severity: 0,
		})
	}

	// IP Forwarding check (Crucial for router/proxy setups)
	if state.System.IPForward {
		results = append(results, models.CheckResult{
			Name:     "IP Forwarding",
			Status:   models.StatusWarn,
			Message:  "IP Forwarding is ENABLED (net.ipv4.ip_forward=1).",
			Severity: 1,
		})
	}

	// 1 & 2. Check Interface UP and IPv4 address
	ifacesRaw := state.Interfaces["parsed"]
	ifaces, ok := ifacesRaw.(map[string][]string)
	hasUpIface := false
	if ok {
		for name, ips := range ifaces {
			if name == "lo" {
				continue
			}
			if len(ips) > 0 {
				hasUpIface = true
				results = append(results, models.CheckResult{
					Name:     "Interface Stack",
					Status:   models.StatusOK,
					Message:  fmt.Sprintf("Interface %s is UP with IP: %v", name, ips[0]),
					Severity: 0,
				})
			}
		}
	}

	if !hasUpIface {
		results = append(results, models.CheckResult{
			Name:     "Interface Stack",
			Status:   models.StatusError,
			Message:  "No active network interfaces with IPv4 found",
			Severity: 3,
		})
	}

	// 3. Default Route
	hasDefault := false
	var gateway string
	defaultCount := 0
	isPrivateGateway := false
	for _, r := range state.Routes {
		routeStr, ok := r.(string)
		if ok && strings.HasPrefix(routeStr, "default via") {
			hasDefault = true
			defaultCount++
			parts := strings.Fields(routeStr)
			if len(parts) >= 3 {
				gw := parts[2]
				if gateway == "" {
					gateway = gw
				}
				// Basic check for private range gateways
				if strings.HasPrefix(gw, "100.64.") || strings.HasPrefix(gw, "172.16.") ||
					strings.HasPrefix(gw, "172.17.") || strings.HasPrefix(gw, "172.31.") {
					isPrivateGateway = true
				}
			}
		}
	}

	if isPrivateGateway {
		results = append(results, models.CheckResult{
			ID:       "PRIVATE_GATEWAY",
			Name:     "Routing Table",
			Status:   models.StatusOK,
			Message:  fmt.Sprintf("Gateway %s is in a private/shared range (CGNAT or local mesh).", gateway),
			Severity: 0,
		})
	}

	if defaultCount > 1 {
		results = append(results, models.CheckResult{
			ID:       "MULTIPLE_DEFAULT_ROUTES",
			Name:     "Routing Table",
			Status:   models.StatusWarn,
			Message:  fmt.Sprintf("Multiple default routes detected (%d)", defaultCount),
			Severity: 2,
		})
	}

	if hasDefault {
		results = append(results, models.CheckResult{
			Name:     "Routing Table",
			Status:   models.StatusOK,
			Message:  fmt.Sprintf("Default route found via gateway %s", gateway),
			Severity: 0,
		})
	} else {
		results = append(results, models.CheckResult{
			Name:     "Routing Table",
			Status:   models.StatusError,
			Message:  "No default route detected in system routing table",
			Severity: 4,
		})
	}

	// 4 & 5. Connectivity (using state.Connectivity which pings external targets)
	if state.Connectivity.IsOnline {
		results = append(results, models.CheckResult{
			ID:       "INTERNET_UP",
			Name:     "Internet Access",
			Status:   models.StatusOK,
			Message:  "Internet connectivity verified (pings to major targets successful)",
			Severity: 0,
		})
	} else {
		results = append(results, models.CheckResult{
			ID:       "INTERNET_DOWN",
			Name:     "Internet Access",
			Status:   models.StatusError,
			Message:  "Critical failure: internet targets are unreachable",
			Details:  state.Connectivity.Extra,
			Severity: 4,
		})
	}

	// 5. Firewall Output Check
	hasOutputDrop := false
	for _, rule := range state.Firewall.Rules {
		if strings.Contains(rule, "-A OUTPUT") && (strings.Contains(rule, "DROP") || strings.Contains(rule, "REJECT")) {
			hasOutputDrop = true
			break
		}
	}
	if hasOutputDrop {
		results = append(results, models.CheckResult{
			ID:       "FIREWALL_OUTPUT_DROP",
			Name:     "Firewall Hardening",
			Status:   models.StatusWarn,
			Message:  "Outbound DROP/REJECT rules detected in firewall config.",
			Severity: 2,
		})
	}

	// 6. DNS Works
	if len(state.DNS.Resolvers) > 0 {
		isLocal := false
		for _, ns := range state.DNS.Resolvers {
			if strings.HasPrefix(ns, "127.") || ns == "::1" {
				isLocal = true
				break
			}
		}
		if isLocal {
			results = append(results, models.CheckResult{
				ID:       "DNS_LOCAL_RESOLVER",
				Name:     "DNS Service",
				Status:   models.StatusWarn,
				Message:  fmt.Sprintf("Local DNS resolver detected: %v", state.DNS.Resolvers),
				Severity: 1,
			})
		}
		status := models.StatusOK
		if !state.Connectivity.DNSWorks {
			status = models.StatusError
		}
		results = append(results, models.CheckResult{
			ID:       "DNS_STATUS",
			Name:     "DNS Service",
			Status:   status,
			Message:  fmt.Sprintf("DNS resolvers are configured: %v", state.DNS.Resolvers),
			Severity: 0,
		})
	} else {
		results = append(results, models.CheckResult{
			ID:       "DNS_MISSING",
			Name:     "DNS Service",
			Status:   models.StatusError,
			Message:  "No DNS resolvers found in /etc/resolv.conf",
			Severity: 4,
		})
	}

	// 7. Conflicting Routes (Basic check for multiple default routes)
	defaultCheckingCount := 0
	var defaultIfaces []string
	for _, r := range state.Routes {
		routeStr, _ := r.(string)
		if strings.HasPrefix(routeStr, "default") {
			defaultCheckingCount++
			parts := strings.Fields(routeStr)
			for i, p := range parts {
				if p == "dev" && i+1 < len(parts) {
					defaultIfaces = append(defaultIfaces, parts[i+1])
				}
			}
		}
	}
	if defaultCount > 1 {
		results = append(results, models.CheckResult{
			Name:     "Route Conflict",
			Status:   models.StatusWarn,
			Message:  fmt.Sprintf("Detected %d default routes, possible metric ambiguity", defaultCount),
			Severity: 1,
		})
	}

	// 9. Firewall Analysis
	if state.Firewall.Enabled {
		if state.Firewall.HasTProxy || state.Firewall.HasRedirects {
			results = append(results, models.CheckResult{
				Name:     "Traffic Interception",
				Status:   models.StatusWarn,
				Message:  "Active transparent proxy or traffic redirection rules found in iptables",
				Severity: 2,
			})
		}
		if state.Firewall.HasDropRules {
			results = append(results, models.CheckResult{
				Name:     "Firewall Hardening",
				Status:   models.StatusOK,
				Message:  "Active DROP/REJECT rules found (Firewall is filtering)",
				Severity: 0,
			})
		}
	}

	// 10. DPI Analysis
	dpiDetected := false
	if state.DPI.SNIBlocking {
		dpiDetected = true
		results = append(results, models.CheckResult{
			ID:       "DPI_SNI_BLOCK",
			Name:     "DPI Restrictions",
			Status:   models.StatusError,
			Message:  "SNI blocking detected (unable to reach restricted domains while others work)",
			Severity: 3,
		})
	}
	if state.DPI.TCP1620Block {
		dpiDetected = true
		results = append(results, models.CheckResult{
			ID:       "DPI_TCP_1620",
			Name:     "DPI Restrictions",
			Status:   models.StatusError,
			Message:  "TCP 16-20 protocol whitelisting detected (garbage data causes instant RST)",
			Severity: 4,
		})
	}

	if !dpiDetected {
		results = append(results, models.CheckResult{
			Name:     "DPI Restrictions",
			Status:   models.StatusOK,
			Message:  "No active DPI filtering detected on standard tests",
			Severity: 0,
		})
	}

	return results
}
