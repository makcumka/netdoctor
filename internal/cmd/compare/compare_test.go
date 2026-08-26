package compare

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	"github.com/spf13/cobra"
)

func TestBuildReportFindsSemanticSignalChanges(t *testing.T) {
	before := diagnosisFile{
		State: models.NetworkState{
			Measurement: models.MeasurementQuality{Grade: "B", ConsistentProbeGroups: 9, ProbeGroupsEvaluated: 10, ConsistencyRatio: 0.9},
			DPI:         models.DPIState{FilterLevel: models.FilterLevelDNS, DNSAnswerInterference: true, DNSInterferenceIP: "78.29.1.40", QUICProbeReliable: true, QUICProbes: []models.QUICProbe{{Domain: "google.com", ResolvedIP: "192.0.2.1", TCPHTTPSOK: true, HTTP3OK: true, Status: "OK"}}},
		},
		Diagnosis: models.Diagnosis{PrimaryCause: models.Cause{Title: "Plaintext DNS Answer Interference"}},
	}
	after := before
	after.State.Measurement.Grade = "A"
	after.State.DPI.DNSAnswerInterference = false
	after.State.DPI.DNSInterferenceIP = ""
	after.State.DPI.FilterLevel = models.FilterLevelNone
	after.Diagnosis.PrimaryCause.Title = "No Known Root Cause Matched"

	report := BuildReport("before.json", "after.json", before, after)
	assertDiff(t, report, "measurement.grade", "B", "A", true)
	assertDiff(t, report, "dpi.dns_answer_interference", "true", "false", true)
	assertDiff(t, report, "dpi.dns_interference_ip", "78.29.1.40", "-", true)
	assertDiff(t, report, "dpi.quic_controls_reliable", "true", "true", false)
}

func TestBuildReportMarksLegacyMissingMeasurementAsNotRecorded(t *testing.T) {
	before := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{FilterLevel: models.FilterLevelNone}}, Diagnosis: models.Diagnosis{PrimaryCause: models.Cause{Title: "No Known Root Cause Matched"}}}
	after := before
	after.State.Measurement = models.MeasurementQuality{Grade: "B"}
	report := BuildReport("old.json", "new.json", before, after)
	assertDiff(t, report, "measurement.grade", "(not recorded)", "B", true)
}

func TestSemanticSnapshotIgnoresRoutineAddressChurn(t *testing.T) {
	before := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{
		DirectProbes: []models.DirectServiceProbe{{Domain: "example.test", ResolvedIP: "192.0.2.1", Status: "OK", TCPConnected: true, TLSCompleted: true, HTTPCompleted: true}},
		QUICProbes:   []models.QUICProbe{{Domain: "quic.test", ResolvedIP: "192.0.2.2", Status: "OK", TCPHTTPSOK: true, HTTP3OK: true}},
		DNSIntegrity: []models.DNSIntegrityProbe{{Domain: "example.test", PlainIPs: []string{"192.0.2.1"}, SuccessfulControls: 2, Divergent: true}},
	}}}
	after := before
	after.State.DPI.DirectProbes[0].ResolvedIP = "198.51.100.1"
	after.State.DPI.QUICProbes[0].ResolvedIP = "198.51.100.2"
	after.State.DPI.DNSIntegrity[0].PlainIPs = []string{"198.51.100.1"}
	b, a := semanticSnapshot(before), semanticSnapshot(after)
	for _, key := range []string{"direct.example.test", "quic.quic.test", "dns.example.test"} {
		if b[key] != a[key] {
			t.Fatalf("routine address churn changed semantic field %s: %q vs %q", key, b[key], a[key])
		}
	}
}

func TestSemanticSnapshotIncludesPerControlOutcomes(t *testing.T) {
	payload := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{
		DirectProbes: []models.DirectServiceProbe{{Domain: "example.test", ResolvedIP: "192.0.2.5", Status: "OK", TCPConnected: true, TLSCompleted: true, HTTPCompleted: true}},
		DNSIntegrity: []models.DNSIntegrityProbe{{Domain: "example.test", PlainIPs: []string{"192.0.2.5"}, SuccessfulControls: 2, Divergent: false}},
	}}}
	s := semanticSnapshot(payload)
	if s["direct.example.test"] == "" || s["dns.example.test"] == "" {
		t.Fatalf("per-control semantic fields missing: %#v", s)
	}
}

func assertDiff(t *testing.T, report Report, key, before, after string, changed bool) {
	t.Helper()
	for _, diff := range report.Differences {
		if diff.Key != key {
			continue
		}
		if diff.Before != before || diff.After != after || diff.Changed != changed {
			t.Fatalf("diff %s=%#v", key, diff)
		}
		return
	}
	t.Fatalf("diff %q missing", key)
}

func TestSemanticSnapshotExcludesDNSPoisonedDirectOutcome(t *testing.T) {
	payload := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{DirectProbes: []models.DirectServiceProbe{{Domain: "blocked.test", Status: "TCP_TIMEOUT", ResolutionSuspect: true}}}}}
	if _, ok := semanticSnapshot(payload)["direct.blocked.test"]; ok {
		t.Fatal("DNS-sink direct outcome should be excluded from semantic A/B diff")
	}
}

func TestSchemaVersionIsComparedExplicitly(t *testing.T) {
	before := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{FilterLevel: models.FilterLevelNone}}, Diagnosis: models.Diagnosis{PrimaryCause: models.Cause{Title: "none"}}}
	after := before
	after.SchemaVersion = "2"
	report := BuildReport("old", "new", before, after)
	assertDiff(t, report, "schema.version", "legacy/1", "2", true)
}

func TestSemanticSnapshotIncludesPCAPCorrelationSemantics(t *testing.T) {
	payload := diagnosisFile{State: models.NetworkState{DPI: models.DPIState{PCAP: &models.PCAPAnalysis{
		ResetCount: 5, CorrelatedResets: 3, ExactCorrelations: 2, IntentCorrelations: 1, TTLAnomalyCount: 1, IPv4UDPPackets: 6, CorrelatedUDP: 4,
		ResetEvents: []models.TCPResetEvidence{
			{ProbeID: "sni-1", ProbeKind: "sni", FlowMatch: "exact_4tuple_time"},
			{ProbeID: "sni-2", ProbeKind: "sni", FlowMatch: "exact_4tuple_time"},
			{ProbeID: "reachability-1", ProbeKind: "reachability", FlowMatch: "unique_remote_intent_syn_time"},
		},
		UDPEvidence: []models.UDPProbeEvidence{
			{ProbeID: "quic-1", ProbeKind: "quic", Direction: "outbound", ProtocolHint: "quic_initial"},
			{ProbeID: "quic-1", ProbeKind: "quic", Direction: "inbound", ProtocolHint: "quic_packet"},
			{ProbeID: "dns-1", ProbeKind: "dns_udp", Direction: "outbound", ProtocolHint: "dns_datagram"},
			{ProbeID: "dns-1", ProbeKind: "dns_udp", Direction: "inbound", ProtocolHint: "dns_datagram"},
		},
	}}}}
	s := semanticSnapshot(payload)
	want := map[string]string{
		"pcap.reset_count": "5", "pcap.correlated_resets": "3", "pcap.exact_correlations": "2", "pcap.intent_correlations": "1", "pcap.ttl_anomaly_count": "1",
		"pcap.ipv4_udp_packets": "6", "pcap.correlated_udp_packets": "4",
		"pcap.correlation_kinds": "reachability:unique_remote_intent_syn_time=1,sni:exact_4tuple_time=2",
		"pcap.udp_probe_hints":   "dns_udp:inbound:dns_datagram=1,dns_udp:outbound:dns_datagram=1,quic:inbound:quic_packet=1,quic:outbound:quic_initial=1",
	}
	for key, value := range want {
		if s[key] != value {
			t.Fatalf("%s=%q want=%q snapshot=%#v", key, s[key], value, s)
		}
	}
}

func TestSemanticSnapshotOmitsPCAPFieldsWhenCaptureWasNotRun(t *testing.T) {
	s := semanticSnapshot(diagnosisFile{State: models.NetworkState{DPI: models.DPIState{}}})
	if _, ok := s["pcap.reset_count"]; ok {
		t.Fatalf("absent capture must not look like zero-RST capture: %#v", s)
	}
}

func TestRenderTextUsesRussianLabels(t *testing.T) {
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetContext(i18n.WithLanguage(context.Background(), i18n.Russian))
	renderText(cmd, Report{BeforeFile: "a.json", AfterFile: "b.json", Differences: []Difference{{Key: "dpi.test", Before: "false", After: "true", Changed: true}}})
	for _, want := range []string{"СЕМАНТИЧЕСКОЕ СРАВНЕНИЕ NETDOCTOR", "До:", "После:", "Изменено семантических полей"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q: %s", want, out.String())
		}
	}
}
