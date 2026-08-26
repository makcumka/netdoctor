package reporters

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/muesli/reflow/wordwrap"

	"github.com/charmbracelet/lipgloss"
	"github.com/maxim/netdoctor/pkg/models"
)

var (
	styleOK           = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	styleWarn         = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	styleError        = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	styleHeaderText   = lipgloss.NewStyle().Bold(true).Underline(true)
	styleDiagnosisBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("63")).Padding(0, 2).MarginTop(1)
	styleSubHeader    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("99"))
)

type CLIReporter struct{}

func NewCLIReporter() *CLIReporter { return &CLIReporter{} }

func (r *CLIReporter) Report(ctx context.Context, state *models.NetworkState, results []models.CheckResult, diagnosis models.Diagnosis, isJSON bool, verbose bool) error {
	expertMode := state.Metadata != nil && state.Metadata["expert_mode"] == "true"
	if isJSON {
		payload := map[string]interface{}{"schema_version": "2", "state": state, "results": results, "diagnosis": diagnosis}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Println("\n" + styleHeaderText.Render("NETWORK DIAGNOSIS REPORT") + "\n")
	for _, res := range results {
		status := styleOK.Render("[OK]")
		if res.Status == models.StatusWarn {
			status = styleWarn.Render("[WARN]")
		}
		if res.Status == models.StatusError {
			status = styleError.Render("[ERROR]")
		}
		fmt.Printf("%s %-24s %s\n", status, res.Name+":", res.Message)
	}

	r.reportMeasurementQuality(state)

	var box strings.Builder
	primary := diagnosis.PrimaryCause
	box.WriteString("\n" + styleSubHeader.Render("PRIMARY HYPOTHESIS:") + "\n")
	box.WriteString(fmt.Sprintf("%s %s\n", lipgloss.NewStyle().Bold(true).Render("TITLE:"), primary.Title))
	box.WriteString(lipgloss.NewStyle().Bold(true).Render("INTERPRETATION:") + "\n" + indentWrapped(primary.RootCause, "  ", 96) + "\n")
	box.WriteString(fmt.Sprintf("%s %.1f (rule ordering only; not a probability)\n", lipgloss.NewStyle().Bold(true).Render("RULE-RANK SCORE:"), diagnosis.EvidenceScore))
	box.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render("EXPLANATION:") + "\n" + indentWrapped(strings.TrimSpace(diagnosis.Explanation), "  ", 96) + "\n")
	if len(primary.FixSuggestions) > 0 {
		box.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render("NEXT CHECKS / MITIGATIONS:") + "\n")
		for _, suggestion := range primary.FixSuggestions {
			box.WriteString(indentWrapped(suggestion, "  • ", 96) + "\n")
		}
	}
	if len(diagnosis.SecondaryCauses) > 0 {
		box.WriteString("\n" + styleSubHeader.Render("SECONDARY HYPOTHESES:") + "\n")
		for _, cause := range diagnosis.SecondaryCauses {
			box.WriteString(fmt.Sprintf("  • %s (evidence score %.1f)\n", cause.Title, cause.Score))
		}
	}
	fmt.Println(styleDiagnosisBox.Render(box.String()))

	if state.DPI.DifferentialSignalObserved || verbose || expertMode {
		r.reportDPIAnalysis(state)
	}
	if expertMode {
		r.reportExpertMode(state)
	} else if verbose {
		r.reportPlatformDetails(state)
	}
	return nil
}

func (r *CLIReporter) reportMeasurementQuality(state *models.NetworkState) {
	q := state.Measurement
	if q.Grade == "" {
		return
	}
	grade := styleWarn.Render(q.Grade)
	if q.Grade == "A" {
		grade = styleOK.Render(q.Grade)
	}
	if q.Grade == "D" {
		grade = styleError.Render(q.Grade)
	}
	fmt.Println("\n" + styleSubHeader.Render("MEASUREMENT QUALITY:"))
	fmt.Printf("  Grade %s — measurement setup quality, not censorship probability.\n", grade)
	fmt.Printf("  Path evidence: interface-bound=%v interface-observed=%v local-interception-possible=%v\n", q.InterfaceBound, q.InterfaceObserved, q.LocalInterceptionPossible)
	fmt.Printf("  Controls: DoH-min=%d UDP53-reliable=%v QUIC=%d/%d WireGuard=%d/%d\n", q.DNSHTTPSControlsMin, q.UDPControlReliable, q.QUICControlsSuccessful, q.QUICControlsTotal, q.WireGuardControlsSuccessful, q.WireGuardControlsTotal)
	fmt.Printf("  Repeatability: %d/%d probe groups consistent (%.0f%% observed repeatability).\n", q.ConsistentProbeGroups, q.ProbeGroupsEvaluated, q.ConsistencyRatio*100)
	if len(q.Limitations) > 0 {
		fmt.Println("  Limitations:")
		for _, limitation := range q.Limitations {
			fmt.Println("    • " + limitation)
		}
	}
}

func indentWrapped(text, prefix string, width int) string {
	if width <= len(prefix)+8 {
		return prefix + text
	}
	wrapped := wordwrap.String(text, width-len(prefix))
	return prefix + strings.ReplaceAll(wrapped, "\n", "\n"+strings.Repeat(" ", len(prefix)))
}

func (r *CLIReporter) reportDPIAnalysis(state *models.NetworkState) {
	fmt.Println("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("39")).Bold(true).Render("=== DPI & CENSORSHIP MEASUREMENT (OBSERVATIONS + DIFFERENTIAL INFERENCE) ==="))
	if state.DPI.Interface != "" {
		fmt.Printf("\n%s %s\n", styleSubHeader.Render("REQUESTED EGRESS INTERFACE:"), state.DPI.Interface)
	}
	if state.DPI.EgressNote != "" {
		fmt.Printf("%s %s\n", styleSubHeader.Render("EGRESS BINDING:"), state.DPI.EgressNote)
	}
	if state.DPI.PathVerification != "" {
		pathText := state.DPI.PathVerification
		if state.DPI.LocalInterceptionPossible {
			pathText += " (local interception/policy routing still possible; ISP path not fully attributable)"
		}
		fmt.Printf("%s %s\n", styleSubHeader.Render("EGRESS PATH EVIDENCE:"), pathText)
	}
	if state.Metadata != nil && state.Metadata["pcap_path"] != "" {
		fmt.Printf("%s %s\n", styleSubHeader.Render("RAW PACKET CAPTURE:"), state.Metadata["pcap_path"])
	}
	if state.DPI.Summary != "" {
		fmt.Printf("\n%s %s\n", styleSubHeader.Render("SUMMARY:"), state.DPI.Summary)
	}

	fmt.Println("\n" + styleSubHeader.Render("INFERENCE SIGNALS:"))
	fmt.Printf("  %-34s %s\n", "Plaintext DNS answer interference", boolSignal(state.DPI.DNSAnswerInterference, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "Strict blanket L3 whitelist", styleOK.Render("NOT INFERRED BY THIS TEST DESIGN"))
	fmt.Printf("  %-34s %s\n", "Selective IP/prefix interference", boolSignal(state.DPI.SelectiveIPFiltering, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "Destination-context TLS", boolSignal(state.DPI.ContextualTLSInterference, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "UDP/53 impairment vs TCP/53", boolSignal(state.DPI.L4UDPRestricted, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "HTTP/3 QUIC path impairment", boolSignal(state.DPI.QUICRestricted, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "WireGuard handshake differential", boolSignal(state.DPI.WireGuardHandshakeImpairment, "OBSERVED (AMBIGUOUS)", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "SNI-dependent TLS interference", boolSignal(state.DPI.SNIBlocking, "OBSERVED", "NOT ESTABLISHED"))
	fmt.Printf("  %-34s %s\n", "RST origin attribution", styleOK.Render("NOT PERFORMED"))

	if len(state.DPI.Evidence) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("EVIDENCE:"))
		for _, item := range state.DPI.Evidence {
			fmt.Println("  • " + item)
		}
	}
	if len(state.DPI.Warnings) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("MEASUREMENT LIMITATIONS:"))
		for _, item := range state.DPI.Warnings {
			fmt.Println("  • " + item)
		}
	}

	if state.DPI.PCAP != nil {
		pcap := state.DPI.PCAP
		fmt.Println("\n" + styleSubHeader.Render("PACKET-LEVEL TCP RESET OBSERVATIONS:"))
		fmt.Printf("  Link type: %s (%d) | packets=%d | IPv4/TCP=%d | IPv4/UDP=%d | RST=%d | correlated RST=%d (exact=%d intent=%d) | correlated UDP=%d | TTL-anomalous RST=%d\n", pcap.LinkTypeName, pcap.LinkType, pcap.PacketsParsed, pcap.IPv4TCPPackets, pcap.IPv4UDPPackets, pcap.ResetCount, pcap.CorrelatedResets, pcap.ExactCorrelations, pcap.IntentCorrelations, pcap.CorrelatedUDP, pcap.TTLAnomalyCount)
		if state.DPI.RawResetObserved {
			fmt.Printf("  Configured TLS server port %d: %d observed source-port reset(s), origin unattributed.\n", state.DPI.RawResetServerPort, state.DPI.RawResetCount)
		}
		maxEvents := len(pcap.ResetEvents)
		if maxEvents > 20 {
			maxEvents = 20
		}
		for i, event := range pcap.ResetEvents[:maxEvents] {
			fmt.Printf("  RST #%d %s:%d -> %s:%d TTL=%d baseline=%d/%d delta=%d timing=%.3fms\n", i+1, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.TTL, event.BaselineTTL, event.BaselineSamples, event.TTLDelta, event.TriggerDelayMs)
			fmt.Printf("    SEQ/ACK: %s (plausible=%v) | attribution=%s\n", event.SequenceRelation, event.SequencePlausible, event.Attribution)
			if event.ProbeID != "" {
				fmt.Printf("    Probe correlation: %s kind=%s label=%q match=%s\n", event.ProbeID, event.ProbeKind, event.ProbeLabel, event.FlowMatch)
			}
		}
		if len(pcap.ResetEvents) > maxEvents {
			fmt.Printf("  ... %d additional RST event(s) omitted from CLI output; use --json or `netdoctor pcap FILE --json` for all events.\n", len(pcap.ResetEvents)-maxEvents)
		}
		if len(pcap.UDPEvidence) > 0 {
			fmt.Println("  Correlated UDP probe events:")
			maxUDP := len(pcap.UDPEvidence)
			if maxUDP > 20 {
				maxUDP = 20
			}
			for _, event := range pcap.UDPEvidence[:maxUDP] {
				fmt.Printf("    %s %s:%d -> %s:%d probe=%s kind=%s hint=%s\n", event.Direction, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.ProbeID, event.ProbeKind, event.ProtocolHint)
			}
			if len(pcap.UDPEvidence) > maxUDP {
				fmt.Printf("    ... %d additional UDP event(s) omitted; use --json for all events.\n", len(pcap.UDPEvidence)-maxUDP)
			}
		}
		fmt.Println("  Conclusion: " + pcap.Conclusion)
	}

	if len(state.DPI.DNSIntegrity) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("DNS INTEGRITY: PLAINTEXT vs TWO DoH/HTTPS CONTROLS:"))
		fmt.Printf("  %-18s %-14s %-18s %-22s %-22s %-10s %-8s %s\n", "DOMAIN", "FAMILY", "PLAINTEXT A", "CLOUDFLARE DOH", "GOOGLE DOH", "DIVERGENT", "SINK", "GROUP")
		fmt.Println("  " + strings.Repeat("─", 132))
		for _, probe := range state.DPI.DNSIntegrity {
			plain := strings.Join(probe.PlainIPs, ",")
			if plain == "" {
				plain = "ERR: " + probe.PlainError
			}
			controlText := []string{"-", "-"}
			for i, control := range probe.HTTPSControls {
				if i >= len(controlText) {
					break
				}
				controlText[i] = strings.Join(control.IPs, ",")
				if controlText[i] == "" {
					controlText[i] = "ERR: " + control.Error
				}
			}
			group := "control"
			if probe.Suspected {
				group = "suspected"
			}
			fmt.Printf("  %-18s %-14s %-18s %-22s %-22s %-10v %-8v %s\n", probe.Domain, probe.Family, plain, controlText[0], controlText[1], probe.Divergent, probe.SinkMember, group)
		}
	}

	if len(state.DPI.DirectProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("DIRECT SERVICE PROBES:"))
		fmt.Printf("  %-18s %-16s %-18s %-7s %-5s %-5s %-12s %s\n", "DOMAIN", "IP", "STATUS", "TCP", "TLS", "HTTP", "IP SOURCE", "DETAIL")
		fmt.Println("  " + strings.Repeat("─", 112))
		for _, p := range state.DPI.DirectProbes {
			status := styleOK.Render(p.Status)
			if p.Status != "OK" {
				status = styleWarn.Render(p.Status)
			}
			detail := "end-to-end probe completed"
			if p.Status != "OK" {
				detail = p.FailureInterpretation
			}
			if p.ResolutionError != "" {
				detail += "; DNS resolution error: " + p.ResolutionError
			}
			fmt.Printf("  %-18s %-16s %-18s %-7s %-5s %-5s %-12s %s\n", p.Domain, p.ResolvedIP, status, yesNo(p.TCPConnected), yesNo(p.TLSCompleted), yesNo(p.HTTPCompleted), p.ResolutionSource, detail)
		}
	}

	if len(state.DPI.QUICProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("HTTP/3 QUIC CONTROLS (same domain/IP vs HTTPS/TCP baseline):"))
		fmt.Printf("  %-22s %-16s %-6s %-10s %-10s %-24s %s\n", "DOMAIN", "IP", "PORT", "HTTPS/TCP", "HTTP/3", "STATUS", "ERROR")
		fmt.Println("  " + strings.Repeat("─", 112))
		for _, probe := range state.DPI.QUICProbes {
			fmt.Printf("  %-22s %-16s %-6d %-10v %-10v %-24s %s\n", probe.Domain, probe.ResolvedIP, probe.Port, probe.TCPHTTPSOK, probe.HTTP3OK, probe.Status, probe.ErrorClass)
		}
	}

	if len(state.DPI.WireGuardProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("WIREGUARD AUTHENTICATED CONTROLS:"))
		fmt.Printf("  %-18s %-24s %-12s %-12s %-24s %s\n", "NAME", "ENDPOINT", "HTTPS BASE", "WG HANDSHAKE", "STATUS", "NOTE")
		fmt.Println("  " + strings.Repeat("─", 116))
		for _, probe := range state.DPI.WireGuardProbes {
			note := probe.ErrorMsg
			if len(note) > 48 {
				note = note[:45] + "..."
			}
			fmt.Printf("  %-18s %-24s %-12v %-12v %-24s %s\n", probe.Name, probe.Endpoint, probe.BaselineOK, probe.HandshakeOK, probe.Status, note)
		}
		fmt.Println("  Failed handshakes remain ambiguous without server-side responder health evidence.")
	}

	if len(state.DPI.SNIResults) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("SAME-DESTINATION SNI MATRIX:"))
		fmt.Printf("  %-18s %-18s %-14s %-9s %s\n", "TARGET", "SNI", "OUTCOME", "ATTEMPTS", "DETAIL")
		fmt.Println("  " + strings.Repeat("─", 92))
		for _, p := range state.DPI.SNIResults {
			outcome := styleOK.Render("TLS OK")
			detail := "handshake completed"
			if !p.Success {
				outcome = styleWarn.Render(p.ErrorType)
				detail = p.ErrorMsg
				if p.ResetObserved {
					detail = "peer reset observed; reset origin is unknown"
				}
			}
			fmt.Printf("  %-18s %-18s %-14s %-9d %s\n", p.TargetName, p.SNI, outcome, p.Attempts, detail)
		}
	}

	if len(state.DPI.PortProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("L3/L4 CONTROL PROBES:"))
		fmt.Printf("  %-18s %-22s %-14s %s\n", "TARGET", "PROTOCOL", "STATUS", "DETAIL")
		fmt.Println("  " + strings.Repeat("─", 82))
		for _, p := range state.DPI.PortProbes {
			status := styleOK.Render(p.Status)
			if p.Status != "OK" {
				status = styleWarn.Render(p.Status)
			}
			fmt.Printf("  %-18s %-22s %-14s %s\n", p.TargetName, p.Protocol, status, p.ErrorMsg)
		}
	}

	if len(state.DPI.EndpointTTLProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render("ENDPOINT TTL / APPROXIMATE HOP ESTIMATE:"))
		fmt.Println("  Initial TTL is inferred, not observed. These values do not locate a TSPU/middlebox.")
		for _, p := range state.DPI.EndpointTTLProbes {
			fmt.Printf("  • %-16s reply TTL=%-3d approximate hops=%-2d — %s\n", p.Target, p.ResponseTTL, p.EstimatedHops, p.Description)
		}
	}
}

func (r *CLIReporter) reportPlatformDetails(state *models.NetworkState) {
	fmt.Println("\n" + styleHeaderText.Render("PLATFORM DETAILS") + "\n")
	ifaces4, _ := state.Interfaces["parsed"].(map[string][]string)
	ifaces6, _ := state.Interfaces["parsed_ipv6"].(map[string][]string)
	links, _ := state.Interfaces["link_up"].(map[string]bool)
	names := make(map[string]bool)
	for name := range ifaces4 {
		names[name] = true
	}
	for name := range ifaces6 {
		names[name] = true
	}
	for name := range links {
		names[name] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		fmt.Printf("%-12s up=%v ipv4=%v ipv6=%v\n", name+":", links[name], ifaces4[name], ifaces6[name])
	}
	fmt.Printf("\n%-12s %v\n", "DNS:", state.DNS.Resolvers)
}

func (r *CLIReporter) reportExpertMode(state *models.NetworkState) {
	fmt.Println("\n" + styleHeaderText.Render("=== EXPERT ANALYSIS MODE ==="))
	fmt.Println("\n" + styleSubHeader.Render("IP RULES:"))
	for _, rule := range state.Routing.Rules {
		fmt.Println("  • " + rule)
	}
	fmt.Println("\n" + styleSubHeader.Render("KEY FIREWALL / INTERCEPTION RULES:"))
	for table, rules := range state.Firewall.TableRules {
		count := 0
		for _, rule := range rules {
			lower := strings.ToLower(rule)
			if strings.Contains(lower, "redirect") || strings.Contains(lower, "tproxy") || strings.Contains(lower, "mark") || strings.Contains(lower, "drop") || strings.Contains(lower, "reject") {
				if count == 0 {
					fmt.Printf("  [%s]\n", strings.ToUpper(table))
				}
				fmt.Println("    • " + rule)
				count++
				if count >= 15 {
					fmt.Println("    … truncated")
					break
				}
			}
		}
	}
	fmt.Println("\n" + styleSubHeader.Render("PROXY / VPN CONTEXT:"))
	fmt.Printf("  Proxy process: %s | REDIRECT=%v | TPROXY=%v\n", state.Proxy.SuspectedProxy, state.Proxy.HasRedirect, state.Proxy.HasTPROXY)
	fmt.Printf("  VPN mode: %s | interfaces=%v\n", state.VPN.Mode, state.VPN.Interfaces)
}

func boolSignal(value bool, yes, no string) string {
	if value {
		return styleWarn.Render(yes)
	}
	return styleOK.Render(no)
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}
