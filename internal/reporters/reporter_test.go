package reporters

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	err = fn()
	_ = w.Close()
	os.Stdout = old
	data, readErr := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatalf("report failed: %v", err)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(data)
}

func testDiagnosis() models.Diagnosis {
	return models.Diagnosis{
		PrimaryCause:  models.Cause{Title: "Plaintext DNS Answer Interference", RootCause: "Comparative DNS controls support answer interference.", FixSuggestions: []string{"Compare with a controlled A/B path."}},
		EvidenceScore: 22.5, Explanation: "Rule ordering value only.",
	}
}

func TestJSONReportCarriesSchemaAndMeasurementQualityWithoutDirectPathClaim(t *testing.T) {
	state := &models.NetworkState{Measurement: models.MeasurementQuality{Grade: "B", InterfaceBound: true, InterfaceObserved: false, LocalInterceptionPossible: true, ConsistencyRatio: 0.9}}
	out := captureStdout(t, func() error {
		return NewCLIReporter().Report(context.Background(), state, nil, testDiagnosis(), true, false)
	})
	var payload map[string]any
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out)
	}
	if payload["schema_version"] != "2" {
		t.Fatalf("schema_version=%v", payload["schema_version"])
	}
	if !strings.Contains(out, `"measurement_quality"`) || !strings.Contains(out, `"grade": "B"`) {
		t.Fatalf("measurement quality missing: %s", out)
	}
	if strings.Contains(out, "direct_path_verified") {
		t.Fatalf("removed overclaim leaked into JSON: %s", out)
	}
}

func TestCLIReportLabelsRuleScoreAndMeasurementGradeConservatively(t *testing.T) {
	state := &models.NetworkState{Measurement: models.MeasurementQuality{Grade: "B", InterfaceBound: true, LocalInterceptionPossible: true, ConsistentProbeGroups: 9, ProbeGroupsEvaluated: 10, ConsistencyRatio: 0.9, Limitations: []string{"Policy routing limits attribution."}}}
	out := captureStdout(t, func() error {
		return NewCLIReporter().Report(context.Background(), state, nil, testDiagnosis(), false, false)
	})
	for _, want := range []string{"MEASUREMENT QUALITY:", "Grade B", "not censorship probability", "RULE-RANK SCORE:", "not a probability", "Policy routing limits attribution."} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "confidence") {
		t.Fatalf("CLI must not present rule score as confidence:\n%s", out)
	}
}

func TestCLIReportKeepsPCAPProbeCorrelationSeparateFromAttribution(t *testing.T) {
	state := &models.NetworkState{
		Measurement: models.MeasurementQuality{Grade: "B"},
		DPI: models.DPIState{DifferentialSignalObserved: true, PCAP: &models.PCAPAnalysis{
			LinkType: 1, LinkTypeName: "Ethernet", PacketsParsed: 10, IPv4TCPPackets: 10, ResetCount: 1, CorrelatedResets: 1, ExactCorrelations: 1,
			ResetEvents: []models.TCPResetEvidence{{Timestamp: "2026-08-26T12:00:00Z", SrcIP: "203.0.113.2", DstIP: "192.0.2.2", SrcPort: 443, DstPort: 50000, Attribution: "unattributed", ProbeID: "sni-000001", ProbeKind: "sni", ProbeLabel: "control sni=test", FlowMatch: "exact_4tuple_time"}},
			Conclusion:  "Reset remains unattributed.",
		}},
	}
	out := captureStdout(t, func() error {
		return NewCLIReporter().Report(context.Background(), state, nil, testDiagnosis(), false, false)
	})
	for _, want := range []string{"correlated RST=1 (exact=1 intent=0)", "Probe correlation: sni-000001", "attribution=unattributed", "match=exact_4tuple_time"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "injected") || strings.Contains(out, "forged") {
		t.Fatalf("correlation must not be rendered as injection attribution:\n%s", out)
	}
}

func TestCLIReporterUsesRussianHeadingsAndNarrative(t *testing.T) {
	ctx := i18n.WithLanguage(context.Background(), i18n.Russian)
	state := &models.NetworkState{Measurement: models.MeasurementQuality{Grade: "B", Limitations: []string{"Локальное ограничение."}}}
	diagnosis := models.Diagnosis{PrimaryCause: models.Cause{Title: "Тестовая гипотеза", RootCause: "Тестовая интерпретация", FixSuggestions: []string{"Повторить тест"}}, EvidenceScore: 3, Explanation: "Тестовое объяснение"}
	out := captureStdout(t, func() error { return NewCLIReporter().Report(ctx, state, nil, diagnosis, false, false) })
	for _, want := range []string{"ОТЧЁТ О ДИАГНОСТИКЕ СЕТИ", "КАЧЕСТВО ИЗМЕРЕНИЯ:", "ОСНОВНАЯ ГИПОТЕЗА:", "ИНТЕРПРЕТАЦИЯ:", "СЛЕДУЮЩИЕ ПРОВЕРКИ / МЕРЫ:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("Russian output missing %q:\n%s", want, out)
		}
	}
}
