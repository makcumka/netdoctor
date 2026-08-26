package analyzers

import (
	"context"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

func baseState() models.NetworkState {
	return models.NetworkState{
		Interfaces:   map[string]interface{}{"parsed": map[string][]string{"eth0": {"192.168.1.10/24"}}},
		Routes:       []interface{}{"default via 192.168.1.1 dev eth0"},
		Connectivity: models.ConnectivityStatus{IsOnline: true, DNSWorks: true},
		DNS:          models.DNSConfiguration{Resolvers: []string{"1.1.1.1"}},
	}
}

func TestDiagnosticAnalyzer_AllOK(t *testing.T) {
	state := baseState()
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "Host Internet Access", models.StatusOK)
	assertCheck(t, results, "DNS Service", models.StatusOK)
	assertCheck(t, results, "DPI Restrictions", models.StatusOK)
}

func TestDiagnosticAnalyzer_ConservativeDPISignals(t *testing.T) {
	state := baseState()
	state.DPI.SelectiveIPFiltering = true
	state.DPI.L4UDPRestricted = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "Selective IP Reachability", models.StatusWarn)
	assertCheck(t, results, "UDP/53 Differential", models.StatusWarn)
	for _, r := range results {
		if r.Name == "Strict L3 Whitelist" {
			t.Fatal("selective failures must not be promoted to a strict L3 whitelist")
		}
	}
}

func TestDiagnosticAnalyzer_SNIResetDoesNotClaimInjection(t *testing.T) {
	state := baseState()
	state.DPI.SNIBlocking = true
	state.DPI.InconsistentSNI = true
	state.DPI.RawResetObserved = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "SNI-Dependent TLS", models.StatusError)
	assertCheck(t, results, "SNI Inconsistency", models.StatusWarn)
	assertCheck(t, results, "TCP Reset Observation", models.StatusWarn)
	for _, r := range results {
		if r.Name == "Packet Injection" {
			t.Fatal("socket reset observation must not be reported as packet injection")
		}
	}
}

func assertCheck(t *testing.T, results []models.CheckResult, name string, status models.Status) {
	t.Helper()
	for _, result := range results {
		if result.Name == name {
			if result.Status != status {
				t.Fatalf("%s status=%s want=%s", name, result.Status, status)
			}
			return
		}
	}
	t.Fatalf("check %q not found", name)
}

func TestDiagnosticAnalyzer_ContextualTLS(t *testing.T) {
	state := baseState()
	state.DPI.ContextualTLSInterference = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "Destination-Context TLS", models.StatusWarn)
}

func TestDiagnosticAnalyzer_DNSAnswerInterference(t *testing.T) {
	state := baseState()
	state.DPI.DNSAnswerInterference = true
	state.DPI.DNSInterferenceIP = "78.29.1.40"
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "DNS Answer Interference", models.StatusError)
}

func TestDiagnosticAnalyzer_QUICImpairment(t *testing.T) {
	state := baseState()
	state.DPI.QUICRestricted = true
	state.DPI.QUICProbeReliable = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "HTTP/3 QUIC Differential", models.StatusWarn)
}

func TestDiagnosticAnalyzer_WireGuardDifferential(t *testing.T) {
	state := baseState()
	state.DPI.WireGuardHandshakeImpairment = true
	state.DPI.WireGuardProbeReliable = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	assertCheck(t, results, "WireGuard Handshake Differential", models.StatusWarn)
}

func TestWireGuardDifferentialSuppressesGenericDPIOK(t *testing.T) {
	state := baseState()
	state.DPI.WireGuardHandshakeImpairment = true
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	for _, r := range results {
		if r.Name == "DPI Restrictions" && r.Status == models.StatusOK {
			t.Fatal("ambiguous WireGuard differential must not coexist with generic DPI OK")
		}
	}
}

func TestDiagnosticAnalyzer_DoesNotCallAddressedDownLinkUp(t *testing.T) {
	state := baseState()
	state.Interfaces["link_up"] = map[string]bool{"eth0": false}
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	for _, r := range results {
		if r.Name == "Interface Stack" && r.Status == models.StatusOK && strings.Contains(r.Message, "eth0") {
			t.Fatalf("down interface must not be reported UP: %#v", r)
		}
	}
}

func TestDiagnosticAnalyzer_IPv6OnlyInterfaceIsUsable(t *testing.T) {
	state := baseState()
	state.Interfaces = map[string]interface{}{
		"parsed":      map[string][]string{},
		"parsed_ipv6": map[string][]string{"eth0": {"2001:db8::1/64"}},
		"link_up":     map[string]bool{"eth0": true},
	}
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	found := false
	for _, r := range results {
		if r.Name == "Interface Stack" && r.Status == models.StatusOK && strings.Contains(r.Message, "IPv6=2001:db8::1/64") {
			found = true
		}
		if r.Name == "Interface Stack" && r.Status == models.StatusError {
			t.Fatalf("IPv6-only UP interface must not produce no-interface error: %#v", r)
		}
	}
	if !found {
		t.Fatalf("IPv6-only interface not reported usable: %#v", results)
	}
}

func TestDiagnosticAnalyzer_IPv6DefaultRouteIsValid(t *testing.T) {
	state := baseState()
	state.Routes = nil
	state.Metadata = map[string]string{"ip6_route": "default via fe80::1 dev eth0 metric 100\n2001:db8::/64 dev eth0"}
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	for _, r := range results {
		if r.ID == "NO_DEFAULT_ROUTE" {
			t.Fatalf("IPv6 default route must satisfy route check: %#v", r)
		}
	}
	assertCheck(t, results, "Routing Table", models.StatusOK)
}

func TestDiagnosticAnalyzer_DualStackDefaultsAreNotConflict(t *testing.T) {
	state := baseState()
	state.Metadata = map[string]string{"ip6_route": "default via fe80::1 dev eth0\n"}
	results := NewDiagnosticAnalyzer().Analyze(context.Background(), &state)
	for _, r := range results {
		if r.ID == "MULTIPLE_DEFAULT_ROUTES" {
			t.Fatalf("one IPv4 + one IPv6 default is normal dual-stack, not conflict: %#v", r)
		}
	}
}

func TestAnalyzerUsesRussianNarrativeFromContext(t *testing.T) {
	state := &models.NetworkState{
		Routing: models.RoutingState{PolicyRouting: true},
		Interfaces: map[string]interface{}{
			"parsed":      map[string][]string{"eth0": {"192.0.2.2/24"}},
			"parsed_ipv6": map[string][]string{},
			"link_up":     map[string]bool{"eth0": true},
		},
		Routes:       []interface{}{"default via 192.0.2.1 dev eth0"},
		Connectivity: models.ConnectivityStatus{IsOnline: true, DNSWorks: true},
		DNS:          models.DNSConfiguration{Resolvers: []string{"1.1.1.1"}},
	}
	ctx := i18n.WithLanguage(context.Background(), i18n.Russian)
	results := NewDiagnosticAnalyzer().Analyze(ctx, state)
	var found bool
	for _, result := range results {
		if result.ID == "POLICY_ROUTING_ACTIVE" {
			found = true
			if result.Name != "Маршрутизация по политикам" || !strings.Contains(result.Message, "маршрутизация") {
				t.Fatalf("Russian policy-routing result not localized: %#v", result)
			}
		}
	}
	if !found {
		t.Fatal("policy routing result missing")
	}
}
