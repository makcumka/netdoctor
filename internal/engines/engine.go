package engines

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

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

type DiagnosticEngine struct{ Rules []Rule }

func NewDiagnosticEngine() *DiagnosticEngine {
	return &DiagnosticEngine{Rules: []Rule{
		{
			ID: "DPI_MULTIPLE_SIGNALS", Name: "Multiple Distinct Filtering Signals", Weight: 20,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				ids := map[string]bool{"DPI_DNS_ANSWER_INTERFERENCE": true, "DPI_SELECTIVE_IP_FILTERING": true, "DPI_CONTEXTUAL_TLS": true, "DPI_UDP53_IMPAIRMENT": true, "DPI_QUIC_IMPAIRMENT": true, "DPI_SNI_DIFFERENTIAL": true}
				var evidence []string
				for _, r := range curr {
					if ids[r.ID] {
						evidence = append(evidence, r.Message)
					}
				}
				return len(evidence) >= 2, evidence
			},
			RootCause:      "Multiple distinct protocol/control families indicate network-path interference. The measurements do not by themselves identify a specific TSPU device or physical filter location.",
			FixSuggestions: []string{"Repeat the measurement with local transparent proxies disabled", "Compare against a second network or controlled VPN path", "Capture packets when attribution of resets/drop location is required"},
		},

		{
			ID: "DPI_DNS_INTERFERENCE", Name: "Plaintext DNS Answer Interference", Weight: 21,
			Condition:      hasCheck("DPI_DNS_ANSWER_INTERFERENCE"),
			RootCause:      "Multiple unrelated suspected domains converge to the same plaintext-DNS address on the tested path while two independent HTTPS DNS controls return different A records. This is strong differential evidence that plaintext DNS answers are being altered or redirected somewhere on the tested path; ordinary per-resolver CDN variation is not sufficient to trigger this rule.",
			FixSuggestions: []string{"Compare with a second DoH provider/network path", "Use DoH/DoT for name resolution", "Repeat with local transparent proxy rules disabled before attributing the interference to the ISP"},
		},
		{
			ID: "DPI_SELECTIVE_IP", Name: "Selective IP/Prefix Reachability Interference", Weight: 18,
			Condition:      hasCheck("DPI_SELECTIVE_IP_FILTERING"),
			RootCause:      "Several suspected targets fail before TLS while multiple controls remain reachable. This is consistent with selective IP/prefix filtering, routing blackholes, or another destination-specific network-path issue.",
			FixSuggestions: []string{"Repeat against multiple resolved IPs per service", "Compare traceroute/TCP behavior from another network", "Exclude local firewall/TUN policy before attributing the failure to the ISP"},
		},
		{
			ID: "DPI_CONTEXTUAL_TLS", Name: "Destination-Context TLS Interference", Weight: 18.5,
			Condition:      hasCheck("DPI_CONTEXTUAL_TLS"),
			RootCause:      "Multiple suspected services establish TCP but repeatedly fail at TLS, while direct controls succeed and the same suspected SNIs succeed against alternate destination IPs. This points to destination-context filtering/interference rather than a global SNI-only rule.",
			FixSuggestions: []string{"Repeat against multiple IPs for each affected service", "Compare the same matrix over another ISP/VPN path", "Use packet capture to distinguish silent drop from endpoint-side TLS behavior"},
		},
		{
			ID: "DPI_SNI", Name: "SNI-Dependent TLS Interference", Weight: 19,
			Condition:      hasCheck("DPI_SNI_DIFFERENTIAL"),
			RootCause:      "Comparative same-destination TLS probes show a reproducible dependency on ClientHello SNI. This is strong evidence of SNI-aware interference, without proving which device generated it.",
			FixSuggestions: []string{"Repeat with packet capture to distinguish reset from silent drop", "Test ECH where supported", "Compare the same SNI matrix over an independent network path"},
		},
		{
			ID: "DPI_UDP53", Name: "UDP/53 Impairment", Weight: 17,
			Condition:      hasCheck("DPI_UDP53_IMPAIRMENT"),
			RootCause:      "Protocol-valid DNS controls succeed over TCP/53 but fail over UDP/53, supporting UDP/53-specific impairment on the tested path.",
			FixSuggestions: []string{"Confirm with a second resolver and network", "Use TCP/DoT/DoH when UDP DNS is unavailable", "Do not generalize this result to QUIC or WireGuard without protocol-valid controls"},
		},
		{
			ID: "DPI_QUIC", Name: "HTTP/3 QUIC Path Impairment", Weight: 17.5,
			Condition:      hasCheck("DPI_QUIC_IMPAIRMENT"),
			RootCause:      "Protocol-valid HTTP/3 controls fail at QUIC transport on independent domain/IP endpoints while HTTPS/TCP to the same endpoints succeeds repeatedly. This is consistent with UDP/443 QUIC-path impairment, without proving which device or policy causes it.",
			FixSuggestions: []string{"Repeat over a second network path", "Compare with local transparent proxy disabled", "Inspect packet capture for outbound QUIC and ICMP/UDP errors", "Do not generalize the result to all UDP protocols"},
		},
		{
			ID: "WIREGUARD_HANDSHAKE_DIFFERENTIAL", Name: "WireGuard Handshake Differential", Weight: 15.5,
			Condition:      hasCheck("WIREGUARD_HANDSHAKE_DIFFERENTIAL"),
			RootCause:      "Authenticated WireGuard handshakes fail on independent controls while same-IP HTTPS/TCP baselines remain healthy. This can be caused by WireGuard-specific path interference, but responder outage or peer misconfiguration cannot be excluded without server-side health evidence.",
			FixSuggestions: []string{"Verify both diagnostic responders from server-side telemetry", "Confirm the client public key is configured on every responder", "Repeat over another network path", "Do not label this as censorship without responder-health evidence"},
		},
		{
			ID: "TRANSPARENT_PROXY", Name: "Local Transparent Proxy Present", Weight: 12,
			Condition:      hasCheck("PROXY_INTERCEPTION"),
			RootCause:      "Local REDIRECT/TPROXY rules are active and can alter the path or outcome of censorship probes.",
			FixSuggestions: []string{"Inspect nftables/iptables policy routing", "Repeat direct-path tests with the proxy disabled", "Verify interface binding and mark exemptions"},
		},
		{
			ID: "CONNTRACK_EXHAUSTED", Name: "Conntrack Capacity Exhausted", Weight: 14,
			Condition:      hasCheck("CONNTRACK_EXHAUSTED"),
			RootCause:      "The kernel conntrack table is near capacity and can prevent new connections.",
			FixSuggestions: []string{"Investigate connection load before increasing limits", "Inspect nf_conntrack_count and active flows"},
		},
		{
			ID: "FIREWALL_OUTPUT", Name: "Local OUTPUT Filtering", Weight: 13,
			Condition:      hasCheck("FIREWALL_OUTPUT_DROP"),
			RootCause:      "Local OUTPUT drop/reject rules may explain remote probe failures.",
			FixSuggestions: []string{"Inspect rule counters before changing firewall policy", "Temporarily isolate the relevant rule in a controlled test"},
		},
		{
			ID: "VPN_DEFAULT_ROUTE_BROKEN", Name: "VPN Default Route Broken", Weight: 14,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				var vpn, down bool
				var evidence []string
				for _, r := range curr {
					if r.Name == "VPN Status" && strings.Contains(r.Message, "Mode: Full") {
						vpn = true
						evidence = append(evidence, r.Message)
					}
					if r.ID == "INTERNET_DOWN" {
						down = true
						evidence = append(evidence, r.Message)
					}
				}
				return vpn && down, evidence
			},
			RootCause:      "A full-tunnel VPN route is active while connectivity controls fail.",
			FixSuggestions: []string{"Verify VPN peer reachability", "Inspect route and firewall policy", "Test without the VPN"},
		},
		{
			ID: "DNS_FAILURE", Name: "DNS Failure", Weight: 10,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				var evidence []string
				for _, r := range curr {
					if r.Name == "DNS Service" && r.Status == models.StatusError {
						evidence = append(evidence, r.Message)
					}
				}
				return len(evidence) > 0, evidence
			},
			RootCause:      "Configured DNS resolution failed during the measurement.",
			FixSuggestions: []string{"Inspect /etc/resolv.conf and systemd-resolved", "Test the configured resolver directly"},
		},
		{
			ID: "NO_DEFAULT_ROUTE", Name: "No Default Route", Weight: 11,
			Condition: hasCheck("NO_DEFAULT_ROUTE"), RootCause: "The main routing table has no default route.",
			FixSuggestions: []string{"Verify DHCP/network-manager state", "Inspect policy-routing tables before adding a route"},
		},
	}}
}

func hasCheck(id string) func([]models.CheckResult) (bool, []string) {
	return func(curr []models.CheckResult) (bool, []string) {
		for _, r := range curr {
			if r.ID == id {
				return true, []string{r.Message}
			}
		}
		return false, nil
	}
}

func (e *DiagnosticEngine) Diagnose(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	var matched []models.Cause
	for _, rule := range e.Rules {
		if ok, evidence := rule.Condition(results); ok {
			score := rule.Weight + float64(len(evidence))*1.5
			matched = append(matched, models.Cause{ID: rule.ID, Title: rule.Name, RootCause: rule.RootCause, Evidence: evidence, FixSuggestions: rule.FixSuggestions, FixAction: rule.FixAction, FixArgs: rule.FixArgs, Score: score})
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Score > matched[j].Score })
	if len(matched) == 0 {
		return models.Diagnosis{PrimaryCause: models.Cause{Title: "No Known Root Cause Matched", RootCause: "The current rule set found no sufficiently supported issue pattern.", FixSuggestions: []string{"Inspect raw observations if symptoms persist."}}, EvidenceScore: 0, Explanation: "No diagnostic rule matched. This is not proof that the network is healthy."}
	}
	primary := matched[0]
	var secondary []models.Cause
	if len(matched) > 1 {
		secondary = matched[1:]
	}
	evidenceText := strings.TrimSpace(strings.Join(primary.Evidence, "; "))
	evidenceText = strings.TrimRight(evidenceText, ".")
	return models.Diagnosis{
		PrimaryCause: primary, SecondaryCauses: secondary, EvidenceScore: primary.Score,
		Explanation: fmt.Sprintf("Top rule-ranked hypothesis is '%s' (rule-rank score %.1f): %s.", primary.Title, primary.Score, evidenceText),
	}
}

func (e *DiagnosticEngine) Run(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	return e.Diagnose(ctx, results)
}
