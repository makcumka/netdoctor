package engines

import (
	"context"
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestDiagnosticEngine_Diagnose(t *testing.T) {
	engine := NewDiagnosticEngine()

	tests := []struct {
		name              string
		results           []models.CheckResult
		expectedRootCause string
	}{
		{
			name: "No IP Diagnosis",
			results: []models.CheckResult{
				{Name: "Interface Stack", Status: models.StatusError, Message: "No IP"},
			},
			expectedRootCause: "Network interface is down or has no IPv4 address assigned.",
		},
		{
			name: "No Route Diagnosis",
			results: []models.CheckResult{
				{Name: "Interface Stack", Status: models.StatusOK},
				{Name: "Routing Table", Status: models.StatusError},
			},
			expectedRootCause: "The system does not know where to send external traffic (no default gateway).",
		},
		{
			name: "DNS Fail Diagnosis",
			results: []models.CheckResult{
				{Name: "Interface Stack", Status: models.StatusOK},
				{Name: "Routing Table", Status: models.StatusOK},
				{Name: "DNS Service", Status: models.StatusError},
			},
			expectedRootCause: "System-wide DNS resolution is broken or unconfigured.",
		},
		{
			name: "VPN Routing Loop Diagnosis",
			results: []models.CheckResult{
				{Name: "VPN Status", Status: models.StatusOK, Message: "Mode: Full Tunnel"},
				{Name: "Internet Access", Status: models.StatusError},
			},
			expectedRootCause: "VPN is set as default route but is not passing traffic (Tunnel failure).",
		},
		{
			name: "Interception Diagnosis",
			results: []models.CheckResult{
				{Name: "Traffic Interception", Status: models.StatusWarn},
			},
			expectedRootCause: "Iptables is REDIRECTing or TPROXYing traffic. This might indicate an active proxy server or security interception (Clash/Squid).",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			diagnosis := engine.Diagnose(context.Background(), tt.results)

			if diagnosis.PrimaryCause.RootCause != tt.expectedRootCause {
				t.Errorf("%s: expected cause %q, got %q", tt.name, tt.expectedRootCause, diagnosis.PrimaryCause.RootCause)
			}
		})
	}
}
