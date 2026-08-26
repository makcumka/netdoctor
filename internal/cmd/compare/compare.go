package compare

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	"github.com/spf13/cobra"
)

type diagnosisFile struct {
	SchemaVersion string               `json:"schema_version"`
	State         models.NetworkState  `json:"state"`
	Results       []models.CheckResult `json:"results"`
	Diagnosis     models.Diagnosis     `json:"diagnosis"`
}

type Difference struct {
	Key     string `json:"key"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Changed bool   `json:"changed"`
}

type Report struct {
	BeforeFile  string       `json:"before_file"`
	AfterFile   string       `json:"after_file"`
	Differences []Difference `json:"differences"`
}

func NewCommand() *cobra.Command {
	var asJSON bool
	var changedOnly bool
	cmd := &cobra.Command{
		Use:   "compare BEFORE.json AFTER.json",
		Short: "Semantically compare two netdoctor JSON diagnosis runs",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := loadDiagnosis(args[0])
			if err != nil {
				return fmt.Errorf(i18n.T(cmd.Context(), "read BEFORE: %w", "не удалось прочитать BEFORE: %w"), err)
			}
			after, err := loadDiagnosis(args[1])
			if err != nil {
				return fmt.Errorf(i18n.T(cmd.Context(), "read AFTER: %w", "не удалось прочитать AFTER: %w"), err)
			}
			report := BuildReport(args[0], args[1], before, after)
			if changedOnly {
				filtered := report.Differences[:0]
				for _, diff := range report.Differences {
					if diff.Changed {
						filtered = append(filtered, diff)
					}
				}
				report.Differences = filtered
			}
			if asJSON {
				data, err := json.MarshalIndent(report, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
				return nil
			}
			renderText(cmd, report)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output semantic comparison as JSON")
	cmd.Flags().BoolVar(&changedOnly, "changed-only", false, "Show only fields that changed")
	return cmd
}

func loadDiagnosis(path string) (diagnosisFile, error) {
	var payload diagnosisFile
	data, err := os.ReadFile(path)
	if err != nil {
		return payload, err
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return payload, err
	}
	if payload.Diagnosis.PrimaryCause.Title == "" && payload.State.DPI.FilterLevel == "" {
		return payload, fmt.Errorf("file does not look like netdoctor diagnose --json output")
	}
	return payload, nil
}

func BuildReport(beforeFile, afterFile string, before, after diagnosisFile) Report {
	beforeSnapshot := semanticSnapshot(before)
	afterSnapshot := semanticSnapshot(after)
	keys := make(map[string]bool, len(beforeSnapshot)+len(afterSnapshot))
	for key := range beforeSnapshot {
		keys[key] = true
	}
	for key := range afterSnapshot {
		keys[key] = true
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)

	report := Report{BeforeFile: beforeFile, AfterFile: afterFile}
	for _, key := range ordered {
		b, beforeOK := beforeSnapshot[key]
		a, afterOK := afterSnapshot[key]
		if !beforeOK {
			b = "(not recorded)"
		}
		if !afterOK {
			a = "(not recorded)"
		}
		report.Differences = append(report.Differences, Difference{Key: key, Before: b, After: a, Changed: b != a})
	}
	return report
}

func semanticSnapshot(payload diagnosisFile) map[string]string {
	d := payload.State.DPI
	q := payload.State.Measurement
	schemaVersion := payload.SchemaVersion
	if schemaVersion == "" {
		schemaVersion = "legacy/1"
	}
	s := map[string]string{
		"schema.version":                       schemaVersion,
		"diagnosis.primary":                    payload.Diagnosis.PrimaryCause.Title,
		"dpi.filter_level":                     string(d.FilterLevel),
		"dpi.dns_answer_interference":          boolText(d.DNSAnswerInterference),
		"dpi.dns_interference_ip":              emptyDash(d.DNSInterferenceIP),
		"dpi.dns_interference_scope":           emptyDash(d.DNSInterferenceScope),
		"dpi.selective_ip_filtering":           boolText(d.SelectiveIPFiltering),
		"dpi.contextual_tls_interference":      boolText(d.ContextualTLSInterference),
		"dpi.udp53_impairment":                 boolText(d.L4UDPRestricted),
		"dpi.udp53_controls_reliable":          boolText(d.UDPProbeReliable),
		"dpi.quic_impairment":                  boolText(d.QUICRestricted),
		"dpi.quic_controls_reliable":           boolText(d.QUICProbeReliable),
		"dpi.wireguard_handshake_differential": boolText(d.WireGuardHandshakeImpairment),
		"dpi.wireguard_controls_reliable":      boolText(d.WireGuardProbeReliable),
		"dpi.sni_dependent_interference":       boolText(d.SNIBlocking),
		"dpi.raw_tls_port_reset_observed":      boolText(d.RawResetObserved),
		"routing.policy_routing":               boolText(payload.State.Routing.PolicyRouting),
		"vpn.mode":                             emptyDash(payload.State.VPN.Mode),
	}
	if d.PCAP != nil {
		s["pcap.reset_count"] = strconv.Itoa(d.PCAP.ResetCount)
		s["pcap.correlated_resets"] = strconv.Itoa(d.PCAP.CorrelatedResets)
		s["pcap.exact_correlations"] = strconv.Itoa(d.PCAP.ExactCorrelations)
		s["pcap.intent_correlations"] = strconv.Itoa(d.PCAP.IntentCorrelations)
		s["pcap.ipv4_udp_packets"] = strconv.Itoa(d.PCAP.IPv4UDPPackets)
		s["pcap.correlated_udp_packets"] = strconv.Itoa(d.PCAP.CorrelatedUDP)
		s["pcap.ttl_anomaly_count"] = strconv.Itoa(d.PCAP.TTLAnomalyCount)
		kindCounts := make(map[string]int)
		for _, event := range d.PCAP.ResetEvents {
			if event.ProbeID != "" {
				kindCounts[event.ProbeKind+":"+event.FlowMatch]++
			}
		}
		if len(kindCounts) > 0 {
			keys := make([]string, 0, len(kindCounts))
			for key := range kindCounts {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, key := range keys {
				parts = append(parts, key+"="+strconv.Itoa(kindCounts[key]))
			}
			s["pcap.correlation_kinds"] = strings.Join(parts, ",")
		}
		udpCounts := make(map[string]int)
		for _, event := range d.PCAP.UDPEvidence {
			if event.ProbeID == "" {
				continue
			}
			key := event.ProbeKind + ":" + event.Direction + ":" + event.ProtocolHint
			udpCounts[key]++
		}
		if len(udpCounts) > 0 {
			keys := make([]string, 0, len(udpCounts))
			for key := range udpCounts {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, key := range keys {
				parts = append(parts, key+"="+strconv.Itoa(udpCounts[key]))
			}
			s["pcap.udp_probe_hints"] = strings.Join(parts, ",")
		}
	}

	if q.Grade != "" {
		s["measurement.grade"] = q.Grade
		s["measurement.interface_bound"] = boolText(q.InterfaceBound)
		s["measurement.interface_observed"] = boolText(q.InterfaceObserved)
		s["measurement.local_interception"] = boolText(q.LocalInterceptionPossible)
		s["measurement.consistency"] = fmt.Sprintf("%d/%d (%.0f%%)", q.ConsistentProbeGroups, q.ProbeGroupsEvaluated, q.ConsistencyRatio*100)
	}

	// Per-target comparison intentionally focuses on semantic outcomes. Resolved
	// CDN addresses can legitimately rotate between two otherwise equivalent runs.
	for _, probe := range d.DirectProbes {
		if probe.ResolutionSuspect {
			// These outcomes are deliberately excluded from L3/L7 inference because the
			// resolved destination is itself a suspected DNS sink. DNS semantic fields
			// below capture the meaningful change instead.
			continue
		}
		s["direct."+probe.Domain] = strings.Join([]string{probe.Status, "tcp=" + boolText(probe.TCPConnected), "tls=" + boolText(probe.TLSCompleted), "http=" + boolText(probe.HTTPCompleted)}, " ")
	}
	for _, probe := range d.QUICProbes {
		s["quic."+probe.Domain] = strings.Join([]string{probe.Status, "tcp_https=" + boolText(probe.TCPHTTPSOK), "http3=" + boolText(probe.HTTP3OK)}, " ")
	}
	for _, probe := range d.WireGuardProbes {
		s["wireguard."+probe.Name] = strings.Join([]string{probe.Status, "baseline=" + boolText(probe.BaselineOK), "handshake=" + boolText(probe.HandshakeOK)}, " ")
	}
	for _, probe := range d.DNSIntegrity {
		parts := []string{"doh_ok=" + strconv.Itoa(probe.SuccessfulControls), "divergent=" + boolText(probe.Divergent), "sink=" + boolText(probe.SinkMember)}
		if probe.SinkMember {
			plain := strings.Join(probe.PlainIPs, ",")
			if plain == "" {
				plain = "-"
			}
			parts = append(parts, "plain="+plain)
		}
		s["dns."+probe.Domain] = strings.Join(parts, " ")
	}
	return s
}

func renderText(cmd *cobra.Command, report Report) {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, i18n.T(cmd.Context(), "NETDOCTOR SEMANTIC COMPARISON", "СЕМАНТИЧЕСКОЕ СРАВНЕНИЕ NETDOCTOR"))
	fmt.Fprintf(out, i18n.T(cmd.Context(), "Before: %s\nAfter:  %s\n\n", "До:    %s\nПосле: %s\n\n"), report.BeforeFile, report.AfterFile)
	changed := 0
	for _, diff := range report.Differences {
		marker := "="
		if diff.Changed {
			marker = "→"
			changed++
		}
		fmt.Fprintf(out, "%s %-42s %s", marker, diff.Key, diff.Before)
		if diff.Changed {
			fmt.Fprintf(out, "  →  %s", diff.After)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, i18n.T(cmd.Context(), "\nChanged semantic fields: %d/%d\n", "\nИзменено семантических полей: %d/%d\n"), changed, len(report.Differences))
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func emptyDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}
