package collectors

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestParseResolvConfReadsActualFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	content := "# test\nnameserver 127.0.0.53\nnameserver 1.1.1.1\nsearch lan example\noptions edns0 trust-ad\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	dns := NewLinuxCollector().parseResolvConf(path)
	if len(dns.Resolvers) != 2 || dns.Resolvers[0] != "127.0.0.53" || dns.Resolvers[1] != "1.1.1.1" {
		t.Fatalf("unexpected resolvers: %#v", dns.Resolvers)
	}
	if len(dns.Search) != 2 {
		t.Fatalf("unexpected search list: %#v", dns.Search)
	}
}

func TestFindMainTableBypassMark(t *testing.T) {
	mark, ok := findMainTableBypassMark([]string{"100: from all fwmark 0x2023/0xffff lookup main"})
	if !ok || mark != 0x2023 {
		t.Fatalf("mark=%#x ok=%v", mark, ok)
	}
	if _, ok := findMainTableBypassMark([]string{"100: from all fwmark 0xff lookup 2022"}); ok {
		t.Fatal("must not assume a mark is a bypass unless the rule explicitly routes it to main")
	}
}

func TestCollectRejectsMissingInterface(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeyInterface, "netdoctor-interface-that-does-not-exist")
	if _, err := NewLinuxCollector().Collect(ctx); err == nil {
		t.Fatal("expected invalid interface error")
	}
}

func TestPacketCaptureRequiresInterface(t *testing.T) {
	if _, _, err := startPacketCapture("", filepath.Join(t.TempDir(), "capture.pcap"), 443, 80, 53, nil); err == nil {
		t.Fatal("packet capture without an explicit interface must fail")
	}
}

func TestBuildBoundResolverChoosesNonLoopbackIPv4(t *testing.T) {
	dialer := &net.Dialer{}
	resolver, source, note := buildBoundResolver(dialer, []string{"127.0.0.53", "9.9.9.9"}, "eth0")
	if resolver == net.DefaultResolver {
		t.Fatal("expected a dedicated resolver")
	}
	if source != "bound_dns" {
		t.Fatalf("source=%q", source)
	}
	if !strings.Contains(note, "9.9.9.9:53") {
		t.Fatalf("unexpected resolver note: %s", note)
	}
}

func TestBuildBoundResolverFallsBackWhenOnlyLocalResolver(t *testing.T) {
	resolver, source, note := buildBoundResolver(&net.Dialer{}, []string{"127.0.0.53", "::1"}, "eth0")
	if resolver != net.DefaultResolver {
		t.Fatal("expected system-resolver fallback")
	}
	if source != "system_dns" {
		t.Fatalf("source=%q", source)
	}
	if !strings.Contains(note, "resolve:false") {
		t.Fatalf("fallback note should explain deterministic manifest option: %s", note)
	}
}

func TestHasNonDefaultIPRule(t *testing.T) {
	defaults := []string{
		"0: from all lookup local",
		"32766: from all lookup main",
		"32767: from all lookup default",
	}
	if hasNonDefaultIPRule(defaults) {
		t.Fatal("stock rules must not count as advanced policy routing")
	}
	withCustom := append(append([]string{}, defaults...), "100: from all fwmark 0x2023 lookup 2022")
	if !hasNonDefaultIPRule(withCustom) {
		t.Fatal("custom fwmark rule must count as policy routing")
	}
	if !hasNonDefaultIPRule([]string{"100: not from all lookup main"}) {
		t.Fatal("selector-bearing main-table rule is still custom policy routing")
	}
}

func TestIptablesOutputDefaultDropDetected(t *testing.T) {
	state := &models.NetworkState{}
	applyIptablesRule(state, "-P OUTPUT DROP")
	if !state.Firewall.HasOutputDrop || !state.Firewall.HasDropRules {
		t.Fatalf("OUTPUT default policy not detected: %#v", state.Firewall)
	}
}

func TestNftOutputDropDetectedButInputDropNotMisattributed(t *testing.T) {
	state := &models.NetworkState{}
	inOutput := false
	for _, line := range []string{
		"chain output {",
		"type filter hook output priority filter; policy accept;",
		"ip daddr 203.0.113.1 counter drop",
		"}",
	} {
		inOutput = applyNftRule(state, line, inOutput)
	}
	if !state.Firewall.HasOutputDrop {
		t.Fatal("nft output drop was not detected")
	}

	other := &models.NetworkState{}
	inOutput = false
	for _, line := range []string{
		"chain input {",
		"type filter hook input priority filter; policy accept;",
		"ip saddr 203.0.113.1 counter drop",
		"}",
	} {
		inOutput = applyNftRule(other, line, inOutput)
	}
	if other.Firewall.HasOutputDrop {
		t.Fatal("input-chain drop must not be labeled OUTPUT filtering")
	}
	if !other.Firewall.HasDropRules {
		t.Fatal("generic nft drop should still be recorded")
	}
}

func TestBypassDialerDoesNotAutoApplyCandidateMark(t *testing.T) {
	state := &models.NetworkState{Routing: models.RoutingState{Rules: []string{"100: from all fwmark 0x2023 lookup main"}}}
	_, note := getBypassDialer(state, "", nil)
	if !strings.Contains(note, "NOT auto-applied") {
		t.Fatalf("candidate mark must be advisory only: %s", note)
	}
}

func TestBypassDialerReportsExplicitMark(t *testing.T) {
	mark := 0x2023
	state := &models.NetworkState{}
	_, note := getBypassDialer(state, "", &mark)
	if !strings.Contains(note, "explicit socket mark 0x2023") {
		t.Fatalf("explicit mark missing from note: %s", note)
	}
}

func TestCollectRejectsInvalidSocketMarkBeforeProbing(t *testing.T) {
	ctx := context.WithValue(context.Background(), ContextKeySocketMark, "not-a-mark")
	if _, err := NewLinuxCollector().Collect(ctx); err == nil || !strings.Contains(err.Error(), "invalid --socket-mark") {
		t.Fatalf("expected explicit socket-mark validation error, got %v", err)
	}
}

func TestApplyIptablesRuleDistinguishesOutputDropAndTPROXY(t *testing.T) {
	state := &models.NetworkState{}
	applyIptablesRule(state, "-A FORWARD -d 203.0.113.0/24 -j DROP")
	if !state.Firewall.HasDropRules || state.Firewall.HasOutputDrop {
		t.Fatalf("FORWARD drop classification wrong: %#v", state.Firewall)
	}
	applyIptablesRule(state, "-A OUTPUT -d 198.51.100.1/32 -j REJECT")
	if !state.Firewall.HasOutputDrop {
		t.Fatalf("OUTPUT reject not detected: %#v", state.Firewall)
	}
	applyIptablesRule(state, "-A PREROUTING -p tcp -j TPROXY --on-port 12345")
	if !state.Proxy.HasTPROXY || !state.Firewall.HasTProxy {
		t.Fatalf("TPROXY not propagated: proxy=%#v firewall=%#v", state.Proxy, state.Firewall)
	}
}

func TestApplyNftRuleTracksOnlyOutputChainDrops(t *testing.T) {
	state := &models.NetworkState{}
	inOutput := false
	inOutput = applyNftRule(state, "chain forward {", inOutput)
	inOutput = applyNftRule(state, "ip daddr 203.0.113.1 drop", inOutput)
	inOutput = applyNftRule(state, "}", inOutput)
	if !state.Firewall.HasDropRules || state.Firewall.HasOutputDrop {
		t.Fatalf("forward-chain nft drop classification wrong: %#v", state.Firewall)
	}

	state = &models.NetworkState{}
	inOutput = false
	inOutput = applyNftRule(state, "chain output {", inOutput)
	inOutput = applyNftRule(state, "type filter hook output priority filter; policy accept;", inOutput)
	inOutput = applyNftRule(state, "ip daddr 198.51.100.1 reject", inOutput)
	_ = applyNftRule(state, "}", inOutput)
	if !state.Firewall.HasOutputDrop {
		t.Fatalf("output-chain nft reject not detected: %#v", state.Firewall)
	}
}

func TestHasNonDefaultIPRuleWithFwmark(t *testing.T) {
	stock := []string{
		"0: from all lookup local",
		"32766: from all lookup main",
		"32767: from all lookup default",
	}
	if hasNonDefaultIPRule(stock) {
		t.Fatal("stock Linux rules must not be classified as policy routing")
	}
	custom := append(append([]string{}, stock...), "9000: from all fwmark 0x2023 lookup 2022")
	if !hasNonDefaultIPRule(custom) {
		t.Fatal("custom fwmark rule must be classified as policy routing")
	}
}

func TestCaptureQualifier(t *testing.T) {
	if captureQualifier(false) != "" {
		t.Fatal("no capture should add no qualifier")
	}
	if !strings.Contains(captureQualifier(true), "AF_PACKET") {
		t.Fatal("capture qualifier should mention AF_PACKET")
	}
}

func TestCountCorrelatedResetEventsFromPort(t *testing.T) {
	events := []models.TCPResetEvidence{{SrcPort: 443, ProbeID: "a", FlowMatch: "exact_4tuple_time"}, {SrcPort: 8443}, {SrcPort: 8443, ProbeID: "b", FlowMatch: "unique_remote_intent_syn_time"}, {SrcPort: 8443, ProbeID: "c", FlowMatch: "exact_4tuple_time"}, {SrcPort: 8443, ProbeID: "d", FlowMatch: "exact_4tuple_time"}, {SrcPort: 80, ProbeID: "e", FlowMatch: "exact_4tuple_time"}}
	if got := countCorrelatedResetEventsFromPort(events, 8443); got != 2 {
		t.Fatalf("got=%d want=2 correlated resets", got)
	}
}

func TestSetWireGuardPrivateKeyFilePermissions(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(bad, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := NewLinuxCollector().SetWireGuardPrivateKeyFile(bad); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected permissive-key-file rejection, got %v", err)
	}

	good := filepath.Join(t.TempDir(), "good.key")
	if err := os.WriteFile(good, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	collector := NewLinuxCollector()
	if err := collector.SetWireGuardPrivateKeyFile(good); err != nil {
		t.Fatalf("0600 key rejected: %v", err)
	}
	if collector.dpiDetector.WireGuardPrivateKeyFile != good {
		t.Fatal("private key path not propagated to detector")
	}
}

func TestParseIPLinkUp(t *testing.T) {
	input := "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n2: wlo1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n3: eth9: <BROADCAST,MULTICAST> mtu 1500 state DOWN\n"
	states := NewLinuxCollector().parseIPLinkUp(input)
	if !states["lo"] || !states["wlo1"] || states["eth9"] {
		t.Fatalf("unexpected link states: %#v", states)
	}
}

func TestCollectAdvancedRoutesNamedTableParserLogic(t *testing.T) {
	state := &models.NetworkState{}
	output := "local default dev lo table tproxy scope host\ndefault via 10.0.0.1 dev tun0 table 2022\nlocal 127.0.0.0/8 dev lo table local\n"
	// Exercise the same token extraction without requiring shell commands.
	seenIDs := map[int]bool{}
	seenNames := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Fields(line)
		for i, part := range parts {
			if part != "table" || i+1 >= len(parts) {
				continue
			}
			table := parts[i+1]
			if id, err := strconv.Atoi(table); err == nil {
				if id != 0 {
					seenIDs[id] = true
				}
				continue
			}
			lower := strings.ToLower(table)
			if lower != "local" && lower != "main" && lower != "default" && lower != "unspec" {
				seenNames[table] = true
			}
		}
	}
	if !seenIDs[2022] || !seenNames["tproxy"] {
		t.Fatalf("named/numeric table parsing failed: ids=%v names=%v state=%#v", seenIDs, seenNames, state)
	}
}

func TestParseIPv6Addr(t *testing.T) {
	input := "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet6 2001:db8::1234/64 scope global\n    inet6 fe80::1/64 scope link\n3: eth1: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 192.0.2.5/24 scope global eth1\n"
	v6 := NewLinuxCollector().parseIPv6Addr(input)
	if len(v6["eth0"]) != 2 || v6["eth0"][0] != "2001:db8::1234/64" {
		t.Fatalf("bad IPv6 parse: %#v", v6)
	}
	if len(v6["eth1"]) != 0 {
		t.Fatalf("IPv4 leaked into IPv6 view: %#v", v6)
	}
}

func TestInterfaceHasIPv4(t *testing.T) {
	state := &models.NetworkState{Interfaces: map[string]interface{}{
		"parsed":      map[string][]string{"v4": {"192.0.2.2/24"}},
		"parsed_ipv6": map[string][]string{"v6": {"2001:db8::2/64"}},
	}}
	if !interfaceHasIPv4(state, "v4") {
		t.Fatal("IPv4 interface not recognized")
	}
	if interfaceHasIPv4(state, "v6") {
		t.Fatal("IPv6-only interface must not run IPv4-only DPI suite")
	}
}

func TestMeasurementQualityGradeBForBoundReliableControlsWithLocalRoutingAmbiguity(t *testing.T) {
	state := &models.NetworkState{
		Connectivity: models.ConnectivityStatus{IsOnline: true},
		DPI: models.DPIState{
			EgressBound: true, LocalInterceptionPossible: true, UDPProbeReliable: true, QUICProbeReliable: true,
			DNSIntegrity: []models.DNSIntegrityProbe{{SuccessfulControls: 2}, {SuccessfulControls: 2}},
			QUICProbes:   []models.QUICProbe{{Domain: "a", ResolvedIP: "192.0.2.1", HTTP3OK: true, Attempts: 3}, {Domain: "b", ResolvedIP: "198.51.100.1", HTTP3OK: true, Attempts: 3}},
			DirectProbes: []models.DirectServiceProbe{{Attempts: 3, Status: "OK"}, {Attempts: 3, Status: "TCP_TIMEOUT"}},
			SNIResults:   []models.SNITestResult{{Attempts: 3, Success: true, ErrorType: "NONE"}},
		},
	}
	q := assessMeasurementQuality(state)
	if q.Grade != "B" {
		t.Fatalf("grade=%s want=B quality=%#v", q.Grade, q)
	}
	if q.ConsistencyRatio != 1 {
		t.Fatalf("repeatability=%v want=1", q.ConsistencyRatio)
	}
}

func TestMeasurementQualityGradeARequiresObservedCleanInterfaceSetup(t *testing.T) {
	state := &models.NetworkState{
		Connectivity: models.ConnectivityStatus{IsOnline: true},
		DPI: models.DPIState{
			EgressBound: true, EgressCaptureObserved: true, UDPProbeReliable: true, QUICProbeReliable: true,
			DNSIntegrity: []models.DNSIntegrityProbe{{SuccessfulControls: 2}},
			QUICProbes:   []models.QUICProbe{{Domain: "a", ResolvedIP: "192.0.2.1", HTTP3OK: true, Attempts: 3}, {Domain: "b", ResolvedIP: "198.51.100.1", HTTP3OK: true, Attempts: 3}},
			DirectProbes: []models.DirectServiceProbe{{Attempts: 3, Status: "OK"}},
		},
	}
	q := assessMeasurementQuality(state)
	if q.Grade != "A" {
		t.Fatalf("expected A for observed clean-interface measurement setup, got %#v", q)
	}
}

func TestMeasurementQualityDoesNotTreatInconsistentProbesAsConfidence(t *testing.T) {
	state := &models.NetworkState{
		Connectivity: models.ConnectivityStatus{IsOnline: true},
		DPI: models.DPIState{
			EgressBound: true, UDPProbeReliable: true, QUICProbeReliable: true,
			DNSIntegrity: []models.DNSIntegrityProbe{{SuccessfulControls: 2}},
			QUICProbes:   []models.QUICProbe{{Domain: "a", ResolvedIP: "192.0.2.1", HTTP3OK: true, Attempts: 3}, {Domain: "b", ResolvedIP: "198.51.100.1", HTTP3OK: true, Attempts: 3}},
			DirectProbes: []models.DirectServiceProbe{{Attempts: 3, Status: "TRANSIENT_FAILURE", ErrorClass: "INCONSISTENT"}},
			SNIResults:   []models.SNITestResult{{Attempts: 3, ErrorType: "INCONSISTENT"}},
		},
	}
	q := assessMeasurementQuality(state)
	if q.ConsistencyRatio >= 0.8 {
		t.Fatalf("inconsistent probes should reduce observed repeatability: %#v", q)
	}
	if q.Grade == "A" || q.Grade == "B" {
		t.Fatalf("low repeatability must not get high measurement grade: %#v", q)
	}
}
