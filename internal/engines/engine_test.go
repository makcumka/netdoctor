package engines

import (
	"context"
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestDiagnosticEngine_NewEvidenceRules(t *testing.T) {
	engine := NewDiagnosticEngine()
	tests := []struct {
		name  string
		input []models.CheckResult
		title string
	}{
		{"dns interference", []models.CheckResult{{ID: "DPI_DNS_ANSWER_INTERFERENCE", Message: "dns"}}, "Plaintext DNS Answer Interference"},
		{"selective ip", []models.CheckResult{{ID: "DPI_SELECTIVE_IP_FILTERING", Message: "selective"}}, "Selective IP/Prefix Reachability Interference"},
		{"sni", []models.CheckResult{{ID: "DPI_SNI_DIFFERENTIAL", Message: "sni differential"}}, "SNI-Dependent TLS Interference"},
		{"contextual tls", []models.CheckResult{{ID: "DPI_CONTEXTUAL_TLS", Message: "contextual"}}, "Destination-Context TLS Interference"},
		{"udp dns", []models.CheckResult{{ID: "DPI_UDP53_IMPAIRMENT", Message: "udp differential"}}, "UDP/53 Impairment"},
		{"quic", []models.CheckResult{{ID: "DPI_QUIC_IMPAIRMENT", Message: "http3 differential"}}, "HTTP/3 QUIC Path Impairment"},
		{"wireguard", []models.CheckResult{{ID: "WIREGUARD_HANDSHAKE_DIFFERENTIAL", Message: "wg differential"}}, "WireGuard Handshake Differential"},
		{"multiple", []models.CheckResult{{ID: "DPI_SELECTIVE_IP_FILTERING", Message: "selective"}, {ID: "DPI_SNI_DIFFERENTIAL", Message: "sni"}}, "Multiple Distinct Filtering Signals"},
		{"local proxy", []models.CheckResult{{ID: "PROXY_INTERCEPTION", Message: "local proxy"}}, "Local Transparent Proxy Present"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diagnosis := engine.Diagnose(context.Background(), tt.input)
			if diagnosis.PrimaryCause.Title != tt.title {
				t.Fatalf("title=%q want=%q", diagnosis.PrimaryCause.Title, tt.title)
			}
			if diagnosis.EvidenceScore <= 0 {
				t.Fatal("matched diagnosis should have a positive evidence score")
			}
		})
	}
}

func TestDiagnosticEngine_NoMatchIsNotHealthyProbability(t *testing.T) {
	diagnosis := NewDiagnosticEngine().Diagnose(context.Background(), nil)
	if diagnosis.EvidenceScore != 0 {
		t.Fatalf("no-match evidence score=%v want=0", diagnosis.EvidenceScore)
	}
	if diagnosis.PrimaryCause.Title == "Healthy" {
		t.Fatal("absence of a rule match must not be reported as proof of health")
	}
}
