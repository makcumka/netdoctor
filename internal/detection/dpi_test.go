package detection

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDirectDifferentialDoesNotClaimStrictWhitelist(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{DirectProbes: []models.DirectServiceProbe{
		{Domain: "instagram.com", ResolvedIP: "157.240.205.174", FailureStage: "TCP", ErrorClass: "TIMEOUT"},
		{Domain: "telegram.org", ResolvedIP: "149.154.167.99", FailureStage: "TCP", ErrorClass: "UNREACHABLE"},
		{Domain: "ya.ru", TCPConnected: true, TLSCompleted: true},
		{Domain: "vk.com", TCPConnected: true, TLSCompleted: true},
		{Domain: "google.com", TCPConnected: true, TLSCompleted: true},
	}}
	d.analyzeDirectDifferential(&state)
	if !state.SelectiveIPFiltering {
		t.Fatal("expected selective reachability signal")
	}
}

func TestSNIMatrixNegativeEvidenceSuppressesSNIClaim(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{}
	for _, target := range []string{"Yandex", "VK", "MAX"} {
		for _, sni := range []string{"ya.ru", "google.com", "twitter.com", "telegram.org", "rutracker.org", "instagram.com"} {
			state.SNIResults = append(state.SNIResults, models.SNITestResult{TargetName: target, SNI: sni, Success: true})
		}
	}
	d.analyzeSNI(&state)
	if state.SNIBlocking {
		t.Fatal("all suspected SNIs succeeded; SNI-only blocking must not be reported")
	}
	if !state.SNIControlPassed {
		t.Fatal("expected control success")
	}
}

func TestSNIDifferentialRequiresRepeatedSameDestinationControls(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{}
	for _, target := range []string{"Yandex", "VK"} {
		state.SNIResults = append(state.SNIResults,
			models.SNITestResult{TargetName: target, SNI: "ya.ru", Success: true},
			models.SNITestResult{TargetName: target, SNI: "google.com", Success: true},
			models.SNITestResult{TargetName: target, SNI: "twitter.com", ErrorType: "TIMEOUT"},
			models.SNITestResult{TargetName: target, SNI: "instagram.com", ErrorType: "RESET", ResetObserved: true},
		)
	}
	d.analyzeSNI(&state)
	if !state.SNIBlocking {
		t.Fatal("expected reproducible SNI-dependent signal across two targets")
	}
}

func TestDNSUDPDifferential(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{PortProbes: []models.L3PortProbeResult{
		{Protocol: "UDP:53 (DNS-valid)", Status: "NO_RESP"},
		{Protocol: "UDP:53 (DNS-valid)", Status: "NO_RESP"},
		{Protocol: "TCP:53 (DNS-valid)", Status: "OK"},
		{Protocol: "TCP:53 (DNS-valid)", Status: "OK"},
	}}
	d.analyzeDNSUDP(&state)
	if !state.UDPProbeReliable || !state.L4UDPRestricted {
		t.Fatal("expected UDP/53 impairment from valid differential controls")
	}
}

func TestEndpointTTLNeverFabricatesMiddlebox(t *testing.T) {
	probes := NewDPIDetector().analyzeEndpointTTLs(map[string]int{"1.1.1.1": 54})
	if len(probes) != 1 {
		t.Fatalf("len=%d", len(probes))
	}
}

func TestEOFIsNotResetInjection(t *testing.T) {
	class, reset := classifyTLSError(errors.New("EOF"))
	if class != "EOF" || reset {
		t.Fatalf("class=%q reset=%v", class, reset)
	}
}

func TestContextualTLSInterferenceDoesNotBecomeGlobalSNIBlock(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{DirectProbes: []models.DirectServiceProbe{
		{Domain: "twitter.com", TCPConnected: true, FailureStage: "TLS", ErrorClass: "TIMEOUT"},
		{Domain: "facebook.com", TCPConnected: true, FailureStage: "TLS", ErrorClass: "TIMEOUT"},
		{Domain: "rutracker.org", TCPConnected: true, FailureStage: "TLS", ErrorClass: "TIMEOUT"},
		{Domain: "google.com", TCPConnected: true, TLSCompleted: true},
		{Domain: "vk.com", TCPConnected: true, TLSCompleted: true},
	}}
	for _, target := range []string{"Yandex", "VK"} {
		for _, sni := range []string{"twitter.com", "telegram.org", "rutracker.org", "instagram.com"} {
			state.SNIResults = append(state.SNIResults, models.SNITestResult{TargetName: target, SNI: sni, Success: true})
		}
	}
	d.analyzeSNI(&state)
	d.analyzeContextualTLS(&state)
	if !state.ContextualTLSInterference {
		t.Fatal("expected destination-context TLS signal")
	}
	if state.SNIBlocking {
		t.Fatal("alternate-destination SNI success must prevent global SNI-only classification")
	}
}

func TestLoadDPIDetectorManifest(t *testing.T) {
	path := "../../configs/default-probes.json"
	d, err := LoadDPIDetector(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.ControlSNIs) < 2 || len(d.SuspectedSNIs) < 2 || len(d.TestSNIs) != len(d.ControlSNIs)+len(d.SuspectedSNIs) {
		t.Fatalf("manifest was not finalized correctly: controls=%v suspected=%v tests=%v", d.ControlSNIs, d.SuspectedSNIs, d.TestSNIs)
	}
}

func TestLoadDPIDetectorRejectsInvalidIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	content := `{"sni_targets":[{"ip":"not-an-ip","name":"bad"},{"ip":"10.0.0.2","name":"ok"}],"reachability_targets":[],"direct_targets":[{"domain":"a.test","fallback_ip":"10.0.0.3","suspected":true},{"domain":"b.test","fallback_ip":"10.0.0.4","suspected":true},{"domain":"c.test","fallback_ip":"10.0.0.5","suspected":false},{"domain":"d.test","fallback_ip":"10.0.0.6","suspected":false}],"control_snis":["c.test"],"suspected_snis":["a.test"],"dns_controls":[{"ip":"10.0.0.7","name":"dns"}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDPIDetector(path); err == nil {
		t.Fatal("expected invalid IP validation error")
	}
}

func TestDNSIntegrityConvergedSinkMarksDirectProbesSuspect(t *testing.T) {
	state := models.DPIState{
		DNSIntegrity: []models.DNSIntegrityProbe{
			{Domain: "a.test", Family: "fa", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.1"}}, {Provider: "B", IPs: []string{"203.0.113.11"}}}, Divergent: true},
			{Domain: "b.test", Family: "fb", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.2"}}, {Provider: "B", IPs: []string{"203.0.113.12"}}}, Divergent: true},
			{Domain: "c.test", Family: "fc", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.3"}}, {Provider: "B", IPs: []string{"203.0.113.13"}}}, Divergent: true},
		},
		DirectProbes: []models.DirectServiceProbe{{Domain: "a.test", ResolvedIP: "78.29.1.40"}, {Domain: "b.test", ResolvedIP: "198.51.100.44"}, {Domain: "control.test", ResolvedIP: "192.0.2.1"}},
	}
	NewDPIDetector().analyzeDNSIntegrity(&state)
	if !state.DNSAnswerInterference || state.DNSInterferenceIP != "78.29.1.40" {
		t.Fatalf("unexpected DNS inference: %#v", state)
	}
	if !state.DirectProbes[0].ResolutionSuspect || !state.DirectProbes[1].ResolutionSuspect {
		t.Fatal("every domain in the converged DNS anomaly group must be excluded even if a repeated lookup rotates")
	}
	if state.DirectProbes[2].ResolutionSuspect {
		t.Fatal("unrelated control must remain usable")
	}
}

func TestDNSIntegritySingleDivergenceDoesNotClaimInterference(t *testing.T) {
	state := models.DPIState{DNSIntegrity: []models.DNSIntegrityProbe{{Domain: "cdn.test", Family: "cdn", Suspected: true, PlainIPs: []string{"192.0.2.1"}, SuccessfulControls: 2, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"192.0.2.2"}}, {Provider: "B", IPs: []string{"192.0.2.3"}}}, Divergent: true}}}
	NewDPIDetector().analyzeDNSIntegrity(&state)
	if state.DNSAnswerInterference {
		t.Fatal("single resolver divergence can be normal CDN geo behavior")
	}
}

func TestDNSIntegrityRequiresTwoHTTPSControls(t *testing.T) {
	state := models.DPIState{DNSIntegrity: []models.DNSIntegrityProbe{
		{Domain: "a.test", Family: "fa", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 1, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.1"}}}, Divergent: true},
		{Domain: "b.test", Family: "fb", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 1, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.2"}}}, Divergent: true},
		{Domain: "c.test", Family: "fc", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 1, HTTPSControls: []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.3"}}}, Divergent: true},
	}}
	NewDPIDetector().analyzeDNSIntegrity(&state)
	if state.DNSAnswerInterference {
		t.Fatal("one HTTPS DNS control is insufficient for strong DNS interference inference")
	}
}

func TestDNSIntegritySameFamilyConvergenceIsInsufficient(t *testing.T) {
	controls := []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.1"}}, {Provider: "B", IPs: []string{"203.0.113.2"}}}
	state := models.DPIState{DNSIntegrity: []models.DNSIntegrityProbe{
		{Domain: "a1.test", Family: "one-cdn", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
		{Domain: "a2.test", Family: "one-cdn", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
		{Domain: "a3.test", Family: "one-cdn", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
	}}
	NewDPIDetector().analyzeDNSIntegrity(&state)
	if state.DNSAnswerInterference {
		t.Fatal("three domains from one service/CDN family are not enough for strong DNS interference inference")
	}
}

func TestDNSIntegrityBroadScopeWhenControlSharesSink(t *testing.T) {
	controls := []models.DNSHTTPSControl{{Provider: "A", IPs: []string{"203.0.113.1"}}, {Provider: "B", IPs: []string{"203.0.113.2"}}}
	state := models.DPIState{DNSIntegrity: []models.DNSIntegrityProbe{
		{Domain: "a.test", Family: "fa", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
		{Domain: "b.test", Family: "fb", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
		{Domain: "c.test", Family: "fc", Suspected: true, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
		{Domain: "control.test", Family: "control", Suspected: false, PlainIPs: []string{"78.29.1.40"}, SuccessfulControls: 2, HTTPSControls: controls, Divergent: true},
	}}
	NewDPIDetector().analyzeDNSIntegrity(&state)
	if !state.DNSAnswerInterference {
		t.Fatal("expected DNS interference signal")
	}
	if state.DNSInterferenceScope != "broad_dns_redirection" {
		t.Fatalf("scope=%q", state.DNSInterferenceScope)
	}
	if !state.DNSIntegrity[3].SinkMember {
		t.Fatal("control sink member should be marked")
	}
}

func TestLoadDPIDetectorRequiresFamilyLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-family.json")
	content := `{"sni_targets":[{"ip":"10.0.0.1","name":"a"},{"ip":"10.0.0.2","name":"b"}],"reachability_targets":[],"direct_targets":[{"domain":"a.test","fallback_ip":"10.0.0.3","suspected":true},{"domain":"b.test","family":"b","fallback_ip":"10.0.0.4","suspected":true},{"domain":"c.test","family":"c","fallback_ip":"10.0.0.5","suspected":false},{"domain":"d.test","family":"d","fallback_ip":"10.0.0.6","suspected":false}],"control_snis":["c.test"],"suspected_snis":["a.test"],"dns_controls":[{"ip":"10.0.0.7","name":"dns"}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDPIDetector(path); err == nil {
		t.Fatal("missing family label must be rejected")
	}
}

func TestNormalizeProbePortsDefaults(t *testing.T) {
	d := &DPIDetector{}
	if err := normalizeProbePorts(d); err != nil {
		t.Fatal(err)
	}
	if d.TLSPort != 443 || d.HTTPPort != 80 || d.DNSPort != 53 {
		t.Fatalf("unexpected defaults: tls=%d http=%d dns=%d", d.TLSPort, d.HTTPPort, d.DNSPort)
	}
}

func TestNormalizeProbePortsRejectsInvalid(t *testing.T) {
	for name, d := range map[string]*DPIDetector{
		"tls":  {TLSPort: 70000, HTTPPort: 80, DNSPort: 53},
		"http": {TLSPort: 443, HTTPPort: -1, DNSPort: 53},
		"dns":  {TLSPort: 443, HTTPPort: 80, DNSPort: 65536},
	} {
		t.Run(name, func(t *testing.T) {
			if err := normalizeProbePorts(d); err == nil {
				t.Fatal("expected invalid port error")
			}
		})
	}
}

func TestSelectiveIPRequiresIndependentIPsAndFamilies(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{DirectProbes: []models.DirectServiceProbe{
		{Domain: "instagram.com", ResolvedIP: "203.0.113.9", FailureStage: "TCP", ErrorClass: "TIMEOUT"},
		{Domain: "facebook.com", ResolvedIP: "203.0.113.9", FailureStage: "TCP", ErrorClass: "TIMEOUT"},
		{Domain: "ya.ru", TCPConnected: true, TLSCompleted: true},
		{Domain: "vk.com", TCPConnected: true, TLSCompleted: true},
	}}
	d.analyzeDirectDifferential(&state)
	if state.SelectiveIPFiltering {
		t.Fatal("one destination IP / one service family is insufficient for selective-IP inference")
	}
}

func TestSNIDifferentialRequiresTwoControlSNIsPerTarget(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{}
	for _, target := range []string{"A", "B"} {
		state.SNIResults = append(state.SNIResults,
			models.SNITestResult{TargetName: target, SNI: "ya.ru", Success: true},
			models.SNITestResult{TargetName: target, SNI: "twitter.com", ErrorType: "TIMEOUT"},
			models.SNITestResult{TargetName: target, SNI: "instagram.com", ErrorType: "RESET"},
		)
	}
	d.analyzeSNI(&state)
	if state.SNIBlocking {
		t.Fatal("one control SNI per target is insufficient for strong SNI inference")
	}
}

func TestSocketResetDoesNotBecomePacketCaptureResetObservation(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{SNIResults: []models.SNITestResult{
		{TargetName: "A", SNI: "ya.ru", Success: true},
		{TargetName: "A", SNI: "google.com", Success: true},
		{TargetName: "A", SNI: "twitter.com", ErrorType: "RESET", ResetObserved: true},
	}}
	d.analyzeSNI(&state)
	if state.RawResetObserved {
		t.Fatal("socket-level reset must not be represented as packet-capture RST evidence")
	}
}

func TestValidateDNSResponse(t *testing.T) {
	query := dnsQueryPayload()
	response := append([]byte(nil), query...)
	response[2] = 0x81 // QR=1, RD=1
	response[3] = 0x80
	if err := validateDNSResponse(query, response); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}

	reflected := append([]byte(nil), query...)
	if err := validateDNSResponse(query, reflected); err == nil {
		t.Fatal("reflected query without QR must be rejected")
	}

	wrongID := append([]byte(nil), response...)
	wrongID[1] ^= 0xff
	if err := validateDNSResponse(query, wrongID); err == nil {
		t.Fatal("wrong transaction ID must be rejected")
	}

	wrongQD := append([]byte(nil), response...)
	wrongQD[5] = 0
	if err := validateDNSResponse(query, wrongQD); err == nil {
		t.Fatal("wrong question count must be rejected")
	}
}

func TestDNSUDPValidationErrorIsNotTransportSuppression(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{PortProbes: []models.L3PortProbeResult{
		{Protocol: "UDP:53 (DNS-valid)", Status: "ERROR", ErrorMsg: "DNS QR bit is not set"},
		{Protocol: "UDP:53 (DNS-valid)", Status: "ERROR", ErrorMsg: "DNS transaction ID mismatch"},
		{Protocol: "TCP:53 (DNS-valid)", Status: "OK"},
		{Protocol: "TCP:53 (DNS-valid)", Status: "OK"},
	}}
	d.analyzeDNSUDP(&state)
	if state.L4UDPRestricted {
		t.Fatal("malformed DNS replies must not be promoted to L4 transport suppression")
	}
	if len(state.Warnings) == 0 {
		t.Fatal("expected DNS-validation warning")
	}
}

func TestLoadDPIDetectorWireGuardControls(t *testing.T) {
	baseData, err := os.ReadFile("../../configs/default-probes.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(baseData, &manifest); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	manifest["wireguard_controls"] = []map[string]any{
		{"name": "wg-a", "endpoint": "192.0.2.10:51820", "server_public_key": key, "baseline_tls_name": "a.test", "baseline_tcp_port": 443},
		{"name": "wg-b", "endpoint": "198.51.100.10:51820", "server_public_key": key, "baseline_tls_name": "b.test", "baseline_tcp_port": 443},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wg.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDPIDetector(path)
	if err != nil {
		t.Fatalf("valid WireGuard controls rejected: %v", err)
	}
	if len(d.WireGuardControls) != 2 || len(d.WireGuardUDPPorts()) != 1 || d.WireGuardUDPPorts()[0] != 51820 {
		t.Fatalf("WireGuard manifest not normalized: %#v ports=%v", d.WireGuardControls, d.WireGuardUDPPorts())
	}
}

func TestLoadDPIDetectorRejectsSingleWireGuardControl(t *testing.T) {
	baseData, err := os.ReadFile("../../configs/default-probes.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(baseData, &manifest); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	manifest["wireguard_controls"] = []map[string]any{
		{"name": "wg-a", "endpoint": "192.0.2.10:51820", "server_public_key": key, "baseline_tls_name": "a.test"},
	}
	data, _ := json.Marshal(manifest)
	path := filepath.Join(t.TempDir(), "wg-one.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDPIDetector(path); err == nil || !strings.Contains(err.Error(), "at least two") {
		t.Fatalf("expected single-WG-control rejection, got %v", err)
	}
}

func TestDetectorJSONNeverContainsWireGuardPrivateKeyPath(t *testing.T) {
	d := NewDPIDetector()
	d.WireGuardPrivateKeyFile = "/very/secret/wg.key"
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "very/secret") || strings.Contains(string(data), "WireGuardPrivateKeyFile") {
		t.Fatalf("private key path leaked through detector JSON: %s", data)
	}
}

func TestDNSWireQueryAndResponseParsing(t *testing.T) {
	query, id, err := buildDNSWireAQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	var request dnsmessage.Message
	if err := request.Unpack(query); err != nil {
		t.Fatal(err)
	}
	if request.Header.ID != id || request.Header.Response || len(request.Questions) != 1 || request.Questions[0].Type != dnsmessage.TypeA {
		t.Fatalf("bad RFC8484 query: %#v", request)
	}
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeSuccess},
		Questions: request.Questions,
		Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: request.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 55}}}},
	}
	wire, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ips, err := parseDNSWireAResponse(wire, id, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "192.0.2.55" {
		t.Fatalf("ips=%v", ips)
	}
}

func TestDNSWireResponseRejectsWrongIDAndQuestion(t *testing.T) {
	query, id, err := buildDNSWireAQuery("example.com")
	if err != nil {
		t.Fatal(err)
	}
	var request dnsmessage.Message
	if err := request.Unpack(query); err != nil {
		t.Fatal(err)
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: id + 1, Response: true}, Questions: request.Questions}
	wire, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseDNSWireAResponse(wire, id, "example.com"); err == nil {
		t.Fatal("wrong transaction ID accepted")
	}
}

func TestLoadDPIDetectorRejectsInvalidConcurrency(t *testing.T) {
	baseData, err := os.ReadFile("../../configs/default-probes.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(baseData, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest["max_concurrency"] = 100
	data, _ := json.Marshal(manifest)
	path := filepath.Join(t.TempDir(), "bad-concurrency.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDPIDetector(path); err == nil || !strings.Contains(err.Error(), "max_concurrency") {
		t.Fatalf("expected concurrency validation error, got %v", err)
	}
}
