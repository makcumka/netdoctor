package engines

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

// Rule defines logical conditions for identifying specific network issues.
type Rule struct {
	ID             string
	Name           string
	Condition      func([]models.CheckResult) (bool, []string)
	RootCause      string
	Weight         float64
	FixSuggestions []string
	FixAction      string
	FixArgs        []string
}

type DiagnosticEngine struct {
	Rules []Rule
}

func NewDiagnosticEngine() *DiagnosticEngine {
	return &DiagnosticEngine{
		Rules: []Rule{
			{
				ID:     "DPI_RESTRICTIONS",
				Name:   "Active DPI Censorship Detected",
				Weight: 20.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					hasDPI := false
					for _, r := range curr {
						if r.ID == "DPI_SNI_BLOCK" || r.ID == "DPI_TCP_1620" {
							hasDPI = true
							evidence = append(evidence, r.Message)
						}
					}
					return hasDPI, evidence
				},
				RootCause:      "Your ISP or a middlebox is using Deep Packet Inspection to actively filter or block your traffic (e.g. SNI or Protocol Whitelisting).",
				FixSuggestions: []string{"Use stealth VPN/proxy protocols (V2Ray, Xray, Shadowsocks)", "Use DPI bypass tools like GoodbyeDPI or Zapret"},
			},
			{
				ID:     "TRANSPARENT_PROXY_LOOP",
				Name:   "Transparent Proxy Loop",
				Weight: 15.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					hasIntercept := false
					internetDown := false
					hasPolicy := false
					for _, r := range curr {
						if r.ID == "PROXY_DETECT" || r.Name == "Traffic Interception" {
							hasIntercept = true
							evidence = append(evidence, r.Message)
						}
						if r.ID == "INTERNET_DOWN" || (r.Name == "Internet Access" && r.Status == models.StatusError) {
							internetDown = true
							evidence = append(evidence, r.Message)
						}
						if r.ID == "POLICY_ROUTING_ACTIVE" {
							hasPolicy = true
							evidence = append(evidence, r.Message)
						}
					}
					return hasIntercept && internetDown && hasPolicy, evidence
				},
				RootCause:      "Traffic loop caused by transparent proxy (Xray/Clash) and conflicting policy routing rules.",
				FixSuggestions: []string{"Exclude server IP from proxy rules", "Check for recursive routing", "Disable TPROXY/REDIRECT rules temporarily"},
			},
			{
				ID:     "VPN_DEFAULT_ROUTE_BROKEN",
				Name:   "VPN Default Route Broken",
				Weight: 14.5,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					hasVPN := false
					isFullTunnel := false
					internetDown := false
					for _, r := range curr {
						if r.Name == "VPN Status" {
							hasVPN = true
							evidence = append(evidence, r.Message)
							if strings.Contains(r.Message, "Mode: Full") {
								isFullTunnel = true
							}
						}
						if r.ID == "INTERNET_DOWN" || (r.Name == "Internet Access" && r.Status == models.StatusError) {
							internetDown = true
							evidence = append(evidence, r.Message)
						}
					}
					return hasVPN && isFullTunnel && internetDown, evidence
				},
				RootCause:      "VPN is set as default route but is not passing traffic (Tunnel failure).",
				FixSuggestions: []string{"Check VPN subscription", "Verify firewall allows VPN protocol", "Restart VPN client"},
			},
			{
				ID:     "FIREWALL_BLOCK_ALL",
				Name:   "Firewall Blocking All Outbound",
				Weight: 14.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					hasDrop := false
					internetDown := false
					for _, r := range curr {
						if r.ID == "FIREWALL_OUTPUT_DROP" {
							hasDrop = true
							evidence = append(evidence, r.Message)
						}
						if r.ID == "INTERNET_DOWN" || (r.Name == "Internet Access" && r.Status == models.StatusError) {
							internetDown = true
							evidence = append(evidence, r.Message)
						}
					}
					return hasDrop && internetDown, evidence
				},
				RootCause:      "Strict firewall rules (OUTPUT DROP) are blocking internet access.",
				FixSuggestions: []string{"Check iptables -nvL OUTPUT", "Add 'iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT'"},
			},
			{
				ID:     "CONNTRACK_EXHAUSTED",
				Name:   "Conntrack Capacity Exhausted",
				Weight: 13.5,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.ID == "CONNTRACK_EXHAUSTED" {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "The kernel conntrack table is full, preventing new connections (likely DDoS or high-load proxy).",
				FixSuggestions: []string{"Increase sysctl net.netfilter.nf_conntrack_max", "Clear table with 'conntrack -F'"},
			},
			{
				ID:     "DNS_HIJACK",
				Name:   "DNS Hijacking / Broken Local Resolver",
				Weight: 13.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					isLocal := false
					dnsDown := false
					for _, r := range curr {
						if r.ID == "DNS_LOCAL_RESOLVER" {
							isLocal = true
							evidence = append(evidence, r.Message)
						}
						if (r.ID == "DNS_STATUS" || r.Name == "DNS Service") && r.Status == models.StatusError {
							dnsDown = true
							evidence = append(evidence, r.Message)
						}
					}
					return isLocal && dnsDown, evidence
				},
				RootCause:      "System uses a local DNS resolver (127.0.0.1) that is currently unresponsive or misconfigured.",
				FixSuggestions: []string{"Check systemd-resolved status", "Verify local proxy DNS listener", "Switch to 8.8.8.8 in /etc/resolv.conf"},
			},
			{
				ID:     "MULTIPLE_DEFAULT_ROUTES",
				Name:   "Multiple Default Routes Conflict",
				Weight: 12.5,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.ID == "MULTIPLE_DEFAULT_ROUTES" {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "Multiple default gateways detected. Traffic may follow unpredictable paths due to metric conflicts.",
				FixSuggestions: []string{"Delete unnecessary default routes", "Assign explicit metrics (prio) to routes"},
			},
			{
				ID:     "INTERCEPTION",
				Name:   "Traffic Interception / Transparrent Proxy Detected",
				Weight: 11.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.Name == "Traffic Interception" && r.Status == models.StatusWarn {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "Iptables is REDIRECTing or TPROXYing traffic. This might indicate an active proxy server or security interception (Clash/Squid).",
				FixSuggestions: []string{"Check iptables -t nat -L -n", "Review proxy settings on system level"},
			},
			{
				ID:     "NO_IP",
				Name:   "No IP Address",
				Weight: 10.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.Name == "Interface Stack" && r.Status == models.StatusError {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "Network interface is down or has no IPv4 address assigned.",
				FixSuggestions: []string{"Check physical cable", "Enable Wi-Fi", "Check DHCP client"},
			},
			{
				ID:     "NO_DEFAULT_ROUTE",
				Name:   "No Default Route",
				Weight: 9.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.Name == "Routing Table" && r.Status == models.StatusError {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "The system does not know where to send external traffic (no default gateway).",
				FixSuggestions: []string{"Verify DHCP lease", "Manually add default route"},
				FixAction:      "AddDefaultRoute",
				FixArgs:        []string{"192.168.1.1"},
			},
			{
				ID:     "DNS_FAILURE",
				Name:   "DNS Failure",
				Weight: 8.0,
				Condition: func(curr []models.CheckResult) (bool, []string) {
					evidence := []string{}
					for _, r := range curr {
						if r.Name == "DNS Service" && r.Status == models.StatusError {
							evidence = append(evidence, r.Message)
							return true, evidence
						}
					}
					return false, nil
				},
				RootCause:      "System-wide DNS resolution is broken or unconfigured.",
				FixSuggestions: []string{"Verify /etc/resolv.conf", "Use public DNS like 8.8.8.8"},
			},
		},
	}
}

// Diagnose replaces the old Run and provides full compatibility while adding ranking.
func (e *DiagnosticEngine) Diagnose(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	matchedCauses := []models.Cause{}

	for _, rule := range e.Rules {
		if ok, evidence := rule.Condition(results); ok {
			// Calculate score: base weight + evidence count + 5 pts bonus for multiple matches
			score := rule.Weight + float64(len(evidence))
			if len(evidence) > 1 {
				score += 5.0
			}

			matchedCauses = append(matchedCauses, models.Cause{
				ID:             rule.ID,
				Title:          rule.Name,
				RootCause:      rule.RootCause,
				Evidence:       evidence,
				FixSuggestions: rule.FixSuggestions,
				FixAction:      rule.FixAction,
				FixArgs:        rule.FixArgs,
				Score:          score,
			})
		}
	}

	// Rank causes by score descending
	sort.Slice(matchedCauses, func(i, j int) bool {
		return matchedCauses[i].Score > matchedCauses[j].Score
	})

	if len(matchedCauses) == 0 {
		return models.Diagnosis{
			PrimaryCause: models.Cause{
				Title:          "Healthy",
				RootCause:      "All checks passed or no known issue patterns matched.",
				FixSuggestions: []string{"System appears healthy."},
			},
			Confidence:  1.0,
			Explanation: "No problematic network patterns were identified during scanning.",
		}
	}

	primary := matchedCauses[0]
	var secondary []models.Cause
	if len(matchedCauses) > 1 {
		secondary = matchedCauses[1:]
	}

	// Dynamic confidence calculation based on top score vs others
	confidence := 0.7 // base for any match
	if len(matchedCauses) == 1 {
		confidence = 0.95
	} else {
		diff := primary.Score - secondary[0].Score
		if diff > 5 {
			confidence = 0.9
		} else if diff < 1 {
			confidence = 0.4 // Very ambiguous
		}
	}

	explanation := fmt.Sprintf("Primary suspect is '%s' (score %.1f) because: %s.",
		primary.Title, primary.Score, strings.Join(primary.Evidence, "; "))

	return models.Diagnosis{
		PrimaryCause:    primary,
		SecondaryCauses: secondary,
		Confidence:      confidence,
		Explanation:     explanation,
	}
}

// Run is an alias for Diagnose for backward compatibility if needed.
func (e *DiagnosticEngine) Run(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	return e.Diagnose(ctx, results)
}
