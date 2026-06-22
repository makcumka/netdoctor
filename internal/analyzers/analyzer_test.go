package analyzers

import (
	"context"
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestDiagnosticAnalyzer_Analyze(t *testing.T) {
	analyzer := NewDiagnosticAnalyzer()

	tests := []struct {
		name           string
		state          models.NetworkState
		expectedChecks map[string]models.Status
	}{
		{
			name: "All OK Scenario",
			state: models.NetworkState{
				Interfaces: map[string]interface{}{
					"parsed": map[string][]string{
						"eth0": {"192.168.1.10"},
					},
				},
				Routes: []interface{}{
					"default via 192.168.1.1",
				},
				Connectivity: models.ConnectivityStatus{
					IsOnline: true,
				},
				DNS: models.DNSConfiguration{
					Resolvers: []string{"8.8.8.8"},
				},
			},
			expectedChecks: map[string]models.Status{
				"Interface Stack": models.StatusOK,
				"Routing Table":   models.StatusOK,
				"Internet Access": models.StatusOK,
				"DNS Service":     models.StatusOK,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := analyzer.Analyze(context.Background(), &tt.state)

			for checkName, expectedStatus := range tt.expectedChecks {
				found := false
				for _, res := range results {
					if res.Name == checkName {
						found = true
						if res.Status != expectedStatus {
							t.Errorf("%s: check %s status = %v, message = %s", tt.name, checkName, res.Status, res.Message)
						}
					}
				}
				if !found {
					t.Errorf("%s: check %s not found", tt.name, checkName)
				}
			}
		})
	}
}
