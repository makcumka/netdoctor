package detection

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestAnalyzePCAPResetEvidenceIsUnattributed(t *testing.T) {
	var buf bytes.Buffer
	writePCAPGlobal(t, &buf, linkTypeEthernet)
	base := time.Unix(1_700_000_000, 0)
	writePCAPPacket(t, &buf, base, ethernetTCPPacket("10.0.0.1", "203.0.113.10", 50000, 443, 100, 0, 64, tcpFlagSYN, 0))
	writePCAPPacket(t, &buf, base.Add(10*time.Millisecond), ethernetTCPPacket("203.0.113.10", "10.0.0.1", 443, 50000, 500, 101, 51, tcpFlagSYN|tcpFlagACK, 0))
	writePCAPPacket(t, &buf, base.Add(15*time.Millisecond), ethernetTCPPacket("203.0.113.10", "10.0.0.1", 443, 50000, 501, 101, 51, tcpFlagACK, 0))
	writePCAPPacket(t, &buf, base.Add(20*time.Millisecond), ethernetTCPPacket("10.0.0.1", "203.0.113.10", 50000, 443, 101, 501, 64, tcpFlagACK, 100))
	writePCAPPacket(t, &buf, base.Add(35*time.Millisecond), ethernetTCPPacket("203.0.113.10", "10.0.0.1", 443, 50000, 501, 201, 62, tcpFlagRST|tcpFlagACK, 0))

	analysis, err := analyzePCAPReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if analysis.ResetCount != 1 || len(analysis.ResetEvents) != 1 {
		t.Fatalf("unexpected reset analysis: %#v", analysis)
	}
	e := analysis.ResetEvents[0]
	if e.Attribution != "unattributed" {
		t.Fatalf("RST must not be auto-attributed: %#v", e)
	}
	if !e.PriorSYNObserved {
		t.Fatalf("same-flow SYN should be recorded: %#v", e)
	}
	if e.BaselineTTL != 51 || !e.TTLAnomaly || e.TTLDelta != 11 {
		t.Fatalf("expected TTL anomaly versus endpoint baseline: %#v", e)
	}
	if !e.SequencePlausible || e.SequenceRelation != "RST ACK matches end of last outbound segment" {
		t.Fatalf("expected sequence relation: %#v", e)
	}
	if e.TriggerDelayMs != 15 {
		t.Fatalf("trigger delay=%v", e.TriggerDelayMs)
	}
}

func TestAnalyzePCAPRejectsPCAPNG(t *testing.T) {
	_, err := analyzePCAPReader(bytes.NewReader([]byte{0x0a, 0x0d, 0x0d, 0x0a}))
	if err == nil {
		t.Fatal("expected unsupported-format error")
	}
}

func TestDecodeVLANIPv4TCP(t *testing.T) {
	pkt := ethernetTCPPacket("192.0.2.1", "198.51.100.2", 12345, 443, 1, 2, 57, tcpFlagACK, 0)
	vlan := append([]byte(nil), pkt[:12]...)
	vlan = append(vlan, 0x81, 0x00, 0x00, 0x01, 0x08, 0x00)
	vlan = append(vlan, pkt[14:]...)
	decoded, ok := decodeIPv4TCP(vlan, linkTypeEthernet, time.Unix(0, 0))
	if !ok || decoded.ttl != 57 || decoded.srcPort != 12345 || decoded.dstPort != 443 {
		t.Fatalf("bad VLAN decode: ok=%v pkt=%#v", ok, decoded)
	}
}

func writePCAPGlobal(t *testing.T, buf *bytes.Buffer, linkType uint32) {
	t.Helper()
	if err := binary.Write(buf, binary.LittleEndian, uint32(0xa1b2c3d4)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint16(2)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint16(4)); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint32{0, 0, 65535, linkType} {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
}

func writePCAPPacket(t *testing.T, buf *bytes.Buffer, ts time.Time, data []byte) {
	t.Helper()
	vals := []uint32{uint32(ts.Unix()), uint32(ts.Nanosecond() / 1000), uint32(len(data)), uint32(len(data))}
	for _, v := range vals {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := buf.Write(data); err != nil {
		t.Fatal(err)
	}
}

func ethernetTCPPacket(src, dst string, srcPort, dstPort uint16, seq, ack uint32, ttl byte, flags byte, payloadLen int) []byte {
	ipLen := 20 + 20 + payloadLen
	b := make([]byte, 14+ipLen)
	copy(b[0:6], []byte{0, 1, 2, 3, 4, 5})
	copy(b[6:12], []byte{6, 7, 8, 9, 10, 11})
	binary.BigEndian.PutUint16(b[12:14], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = ttl
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	return b
}

func TestAnalyzePCAPSingleBaselineDoesNotClaimTTLAnomaly(t *testing.T) {
	var buf bytes.Buffer
	writePCAPGlobal(t, &buf, linkTypeEthernet)
	base := time.Unix(1_700_000_100, 0)
	writePCAPPacket(t, &buf, base, ethernetTCPPacket("10.0.0.1", "203.0.113.11", 50001, 443, 100, 0, 64, tcpFlagSYN, 0))
	writePCAPPacket(t, &buf, base.Add(10*time.Millisecond), ethernetTCPPacket("203.0.113.11", "10.0.0.1", 443, 50001, 500, 101, 50, tcpFlagSYN|tcpFlagACK, 0))
	writePCAPPacket(t, &buf, base.Add(20*time.Millisecond), ethernetTCPPacket("10.0.0.1", "203.0.113.11", 50001, 443, 101, 501, 64, tcpFlagACK, 40))
	writePCAPPacket(t, &buf, base.Add(30*time.Millisecond), ethernetTCPPacket("203.0.113.11", "10.0.0.1", 443, 50001, 501, 141, 63, tcpFlagRST|tcpFlagACK, 0))

	analysis, err := analyzePCAPReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if analysis.ResetCount != 1 {
		t.Fatalf("reset count=%d", analysis.ResetCount)
	}
	e := analysis.ResetEvents[0]
	if e.BaselineSamples != 1 {
		t.Fatalf("baseline samples=%d", e.BaselineSamples)
	}
	if e.TTLAnomaly {
		t.Fatalf("single baseline sample must not create TTL anomaly: %#v", e)
	}
}

func TestAnalyzePCAPBaselineUsesExactFourTupleAndOnlyEarlierPackets(t *testing.T) {
	var buf bytes.Buffer
	writePCAPGlobal(t, &buf, linkTypeEthernet)
	base := time.Unix(1_700_000_200, 0)
	// Same server IP/port but another client port: must not contaminate baseline.
	writePCAPPacket(t, &buf, base, ethernetTCPPacket("203.0.113.12", "10.0.0.1", 443, 59999, 1, 1, 20, tcpFlagACK, 0))
	// Exact flow has two stable endpoint TTL samples.
	writePCAPPacket(t, &buf, base.Add(5*time.Millisecond), ethernetTCPPacket("203.0.113.12", "10.0.0.1", 443, 50002, 10, 1, 52, tcpFlagACK, 0))
	writePCAPPacket(t, &buf, base.Add(10*time.Millisecond), ethernetTCPPacket("203.0.113.12", "10.0.0.1", 443, 50002, 11, 1, 52, tcpFlagACK, 0))
	writePCAPPacket(t, &buf, base.Add(15*time.Millisecond), ethernetTCPPacket("10.0.0.1", "203.0.113.12", 50002, 443, 100, 11, 64, tcpFlagACK, 10))
	writePCAPPacket(t, &buf, base.Add(20*time.Millisecond), ethernetTCPPacket("203.0.113.12", "10.0.0.1", 443, 50002, 11, 110, 61, tcpFlagRST|tcpFlagACK, 0))
	// Packet after RST with absurd TTL: must not enter baseline.
	writePCAPPacket(t, &buf, base.Add(25*time.Millisecond), ethernetTCPPacket("203.0.113.12", "10.0.0.1", 443, 50002, 12, 110, 5, tcpFlagACK, 0))

	analysis, err := analyzePCAPReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := analysis.ResetEvents[0]
	if e.BaselineSamples != 2 || e.BaselineTTL != 52 || e.TTLDelta != 9 || !e.TTLAnomaly {
		t.Fatalf("wrong exact-flow baseline: %#v", e)
	}
}

func TestCorrelateResetEventsRequiresExactUniqueFlow(t *testing.T) {
	base := time.Unix(1_700_001_000, 0).UTC()
	events := []models.TCPResetEvidence{{
		Timestamp: base.Add(250 * time.Millisecond).Format(time.RFC3339Nano),
		SrcIP:     "203.0.113.20", DstIP: "10.0.0.2", SrcPort: 443, DstPort: 51000, Attribution: "unattributed",
	}}
	flows := []models.ProbeFlow{{
		ProbeID: "sni-000001", ProbeKind: "sni", ProbeLabel: "Alt-A sni=blocked.test", Protocol: "tcp",
		LocalIP: "10.0.0.2", LocalPort: 51000, RemoteIP: "203.0.113.20", RemotePort: 443,
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano),
	}}
	if got := correlateResetEvents(events, flows); got != 1 {
		t.Fatalf("correlated=%d want=1", got)
	}
	if events[0].ProbeID != "sni-000001" || events[0].ProbeKind != "sni" || events[0].FlowMatch != "exact_4tuple_time" {
		t.Fatalf("bad correlation: %#v", events[0])
	}
	if events[0].Attribution != "unattributed" {
		t.Fatalf("correlation must not change attribution: %#v", events[0])
	}
}

func TestCorrelateResetEventsLeavesAmbiguousOrWrongTupleUnmatched(t *testing.T) {
	base := time.Unix(1_700_001_100, 0).UTC()
	newEvent := func() []models.TCPResetEvidence {
		return []models.TCPResetEvidence{{Timestamp: base.Add(100 * time.Millisecond).Format(time.RFC3339Nano), SrcIP: "203.0.113.21", DstIP: "10.0.0.3", SrcPort: 443, DstPort: 52000}}
	}
	flow := models.ProbeFlow{ProbeID: "direct-1", ProbeKind: "direct", ProbeLabel: "example.test", Protocol: "tcp", LocalIP: "10.0.0.3", LocalPort: 52000, RemoteIP: "203.0.113.21", RemotePort: 443, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano)}
	events := newEvent()
	flow2 := flow
	flow2.ProbeID = "direct-2"
	if got := correlateResetEvents(events, []models.ProbeFlow{flow, flow2}); got != 0 || events[0].ProbeID != "" {
		t.Fatalf("ambiguous reused tuple must stay unmatched: %#v", events[0])
	}
	events = newEvent()
	wrong := flow
	wrong.LocalPort = 52001
	if got := correlateResetEvents(events, []models.ProbeFlow{wrong}); got != 0 || events[0].ProbeID != "" {
		t.Fatalf("wrong tuple matched: %#v", events[0])
	}
}

func TestCorrelateResetEventsRequiresTimeWindow(t *testing.T) {
	base := time.Unix(1_700_001_200, 0).UTC()
	events := []models.TCPResetEvidence{{Timestamp: base.Add(3 * time.Second).Format(time.RFC3339Nano), SrcIP: "203.0.113.22", DstIP: "10.0.0.4", SrcPort: 443, DstPort: 53000}}
	flows := []models.ProbeFlow{{ProbeID: "direct-1", ProbeKind: "direct", Protocol: "tcp", LocalIP: "10.0.0.4", LocalPort: 53000, RemoteIP: "203.0.113.22", RemotePort: 443, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano)}}
	if got := correlateResetEvents(events, flows); got != 0 {
		t.Fatalf("out-of-window reset correlated: %#v", events[0])
	}
}

func TestIntentCorrelationRequiresUniqueIntentAndPriorSYN(t *testing.T) {
	base := time.Unix(1_700_001_300, 0).UTC()
	events := []models.TCPResetEvidence{{Timestamp: base.Add(100 * time.Millisecond).Format(time.RFC3339Nano), SrcIP: "203.0.113.30", DstIP: "10.0.0.5", SrcPort: 443, DstPort: 54000, PriorSYNObserved: true, Attribution: "unattributed"}}
	intents := []models.ProbeIntent{{ProbeID: "direct-000009", ProbeKind: "direct", ProbeLabel: "refused.test", Protocol: "tcp", RemoteIP: "203.0.113.30", RemotePort: 443, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(200 * time.Millisecond).Format(time.RFC3339Nano), Outcome: "dial_failed:REFUSED"}}
	total, exact, weak := correlateResetEventsWithIntents(events, nil, intents)
	if total != 1 || exact != 0 || weak != 1 {
		t.Fatalf("counts total=%d exact=%d weak=%d", total, exact, weak)
	}
	if events[0].ProbeID != "direct-000009" || events[0].FlowMatch != "unique_remote_intent_syn_time" {
		t.Fatalf("bad intent match: %#v", events[0])
	}
	if events[0].Attribution != "unattributed" {
		t.Fatalf("intent correlation changed attribution: %#v", events[0])
	}
}

func TestIntentCorrelationRejectsNoSYNOrAmbiguousIntent(t *testing.T) {
	base := time.Unix(1_700_001_400, 0).UTC()
	intent := models.ProbeIntent{ProbeID: "a", ProbeKind: "direct", Protocol: "tcp", RemoteIP: "203.0.113.31", RemotePort: 443, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano)}
	makeEvent := func(syn bool) []models.TCPResetEvidence {
		return []models.TCPResetEvidence{{Timestamp: base.Add(100 * time.Millisecond).Format(time.RFC3339Nano), SrcIP: "203.0.113.31", DstIP: "10.0.0.6", SrcPort: 443, DstPort: 55000, PriorSYNObserved: syn}}
	}
	events := makeEvent(false)
	if total, _, _ := correlateResetEventsWithIntents(events, nil, []models.ProbeIntent{intent}); total != 0 {
		t.Fatalf("intent matched without SYN: %#v", events[0])
	}
	events = makeEvent(true)
	intent2 := intent
	intent2.ProbeID = "b"
	if total, _, _ := correlateResetEventsWithIntents(events, nil, []models.ProbeIntent{intent, intent2}); total != 0 {
		t.Fatalf("ambiguous intents matched: %#v", events[0])
	}
}

func TestCorrelateResetEventsUsesUniqueExactFourTupleAndTime(t *testing.T) {
	base := time.Unix(1_700_001_000, 0).UTC()
	events := []models.TCPResetEvidence{{
		Timestamp: base.Add(200 * time.Millisecond).Format(time.RFC3339Nano),
		SrcIP:     "203.0.113.10", DstIP: "10.0.0.1", SrcPort: 443, DstPort: 50000,
		Attribution: "unattributed",
	}}
	flows := []models.ProbeFlow{{
		ProbeID: "sni-000001", ProbeKind: "sni", ProbeLabel: "Alt-A sni=example.test", Protocol: "tcp",
		LocalIP: "10.0.0.1", LocalPort: 50000, RemoteIP: "203.0.113.10", RemotePort: 443,
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano),
	}}
	if got := correlateResetEvents(events, flows); got != 1 {
		t.Fatalf("correlated=%d want=1 events=%#v", got, events)
	}
	if events[0].ProbeID != "sni-000001" || events[0].ProbeKind != "sni" || events[0].FlowMatch != "exact_4tuple_time" {
		t.Fatalf("unexpected correlation: %#v", events[0])
	}
	if events[0].Attribution != "unattributed" {
		t.Fatalf("correlation must never change attribution: %#v", events[0])
	}
}

func TestCorrelateResetEventsRejectsAmbiguousTupleReuse(t *testing.T) {
	base := time.Unix(1_700_001_100, 0).UTC()
	events := []models.TCPResetEvidence{{
		Timestamp: base.Add(300 * time.Millisecond).Format(time.RFC3339Nano),
		SrcIP:     "203.0.113.20", DstIP: "10.0.0.2", SrcPort: 443, DstPort: 51000,
		Attribution: "unattributed",
	}}
	common := models.ProbeFlow{
		Protocol: "tcp", LocalIP: "10.0.0.2", LocalPort: 51000, RemoteIP: "203.0.113.20", RemotePort: 443,
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano),
	}
	one := common
	one.ProbeID = "direct-1"
	one.ProbeKind = "direct"
	one.ProbeLabel = "a.test"
	two := common
	two.ProbeID = "sni-2"
	two.ProbeKind = "sni"
	two.ProbeLabel = "sni=b.test"
	if got := correlateResetEvents(events, []models.ProbeFlow{one, two}); got != 0 {
		t.Fatalf("ambiguous tuple reuse must remain uncorrelated, got=%d event=%#v", got, events[0])
	}
	if events[0].ProbeID != "" || events[0].FlowMatch != "" {
		t.Fatalf("ambiguous event was guessed: %#v", events[0])
	}
}

func TestCorrelateResetEventsRejectsMatchingTupleOutsideFlowWindow(t *testing.T) {
	base := time.Unix(1_700_001_200, 0).UTC()
	events := []models.TCPResetEvidence{{
		Timestamp: base.Add(5 * time.Second).Format(time.RFC3339Nano),
		SrcIP:     "203.0.113.30", DstIP: "10.0.0.3", SrcPort: 443, DstPort: 52000,
		Attribution: "unattributed",
	}}
	flows := []models.ProbeFlow{{
		ProbeID: "direct-3", ProbeKind: "direct", ProbeLabel: "old.test", Protocol: "tcp",
		LocalIP: "10.0.0.3", LocalPort: 52000, RemoteIP: "203.0.113.30", RemotePort: 443,
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(500 * time.Millisecond).Format(time.RFC3339Nano),
	}}
	if got := correlateResetEvents(events, flows); got != 0 {
		t.Fatalf("event outside flow window must not correlate: %d %#v", got, events[0])
	}
}

func TestDecodeAndCorrelateIPv4UDPQUICInitial(t *testing.T) {
	base := time.Unix(1_700_002_000, 0).UTC()
	payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc}
	frame := ethernetUDPPacket("10.0.0.10", "203.0.113.40", 56000, 443, 64, payload)
	event, ok := decodeIPv4UDP(frame, linkTypeEthernet, base.Add(100*time.Millisecond))
	if !ok {
		t.Fatal("IPv4/UDP packet not decoded")
	}
	flow := models.ProbeFlow{
		ProbeID: "quic-1", ProbeKind: "quic", ProbeLabel: "example.test", Protocol: "udp",
		LocalIP: "10.0.0.10", LocalPort: 56000, RemoteIP: "203.0.113.40", RemotePort: 443,
		StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano),
	}
	events := []models.UDPProbeEvidence{event}
	if got := correlateUDPEvents(events, []models.ProbeFlow{flow}); got != 1 {
		t.Fatalf("correlated=%d event=%#v", got, events[0])
	}
	if events[0].Direction != "outbound" || events[0].ProtocolHint != "quic_initial" || events[0].FlowMatch != "exact_udp_tuple_time" {
		t.Fatalf("bad QUIC evidence: %#v", events[0])
	}
}

func TestUDPFlowWildcardLocalIPMatchesCapturedInterfaceAddress(t *testing.T) {
	base := time.Unix(1_700_002_100, 0).UTC()
	events := []models.UDPProbeEvidence{{Timestamp: base.Add(10 * time.Millisecond).Format(time.RFC3339Nano), SrcIP: "192.0.2.10", DstIP: "198.51.100.10", SrcPort: 57000, DstPort: 53, RawPayload: []byte{1, 2, 3}}}
	flow := models.ProbeFlow{ProbeID: "dns_udp-1", ProbeKind: "dns_udp", Protocol: "udp", LocalIP: "", LocalPort: 57000, RemoteIP: "198.51.100.10", RemotePort: 53, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano)}
	if got := correlateUDPEvents(events, []models.ProbeFlow{flow}); got != 1 {
		t.Fatalf("wildcard local IP did not match: %#v", events)
	}
	if events[0].ProtocolHint != "dns_datagram" {
		t.Fatalf("hint=%q", events[0].ProtocolHint)
	}
}

func TestUDPFlowCorrelationRejectsAmbiguousOrOutOfWindow(t *testing.T) {
	base := time.Unix(1_700_002_200, 0).UTC()
	newEvent := func(ts time.Time) []models.UDPProbeEvidence {
		return []models.UDPProbeEvidence{{Timestamp: ts.Format(time.RFC3339Nano), SrcIP: "10.0.0.1", DstIP: "203.0.113.50", SrcPort: 58000, DstPort: 443, RawPayload: []byte{0x40}}}
	}
	flow := models.ProbeFlow{ProbeID: "quic-a", ProbeKind: "quic", Protocol: "udp", LocalIP: "10.0.0.1", LocalPort: 58000, RemoteIP: "203.0.113.50", RemotePort: 443, StartedAt: base.Format(time.RFC3339Nano), EndedAt: base.Add(time.Second).Format(time.RFC3339Nano)}
	flow2 := flow
	flow2.ProbeID = "quic-b"
	events := newEvent(base.Add(100 * time.Millisecond))
	if got := correlateUDPEvents(events, []models.ProbeFlow{flow, flow2}); got != 0 || events[0].ProbeID != "" {
		t.Fatalf("ambiguous UDP flow was guessed: %#v", events[0])
	}
	events = newEvent(base.Add(3 * time.Second))
	if got := correlateUDPEvents(events, []models.ProbeFlow{flow}); got != 0 {
		t.Fatalf("out-of-window UDP event correlated: %#v", events[0])
	}
}

func TestWireGuardUDPProtocolHints(t *testing.T) {
	cases := []struct {
		typ  uint32
		want string
	}{{1, "wireguard_handshake_initiation"}, {2, "wireguard_handshake_response"}, {3, "wireguard_cookie_reply"}, {4, "wireguard_transport_data"}}
	for _, tc := range cases {
		payload := make([]byte, 32)
		binary.LittleEndian.PutUint32(payload[:4], tc.typ)
		if got := udpProtocolHint("wireguard", payload); got != tc.want {
			t.Fatalf("type=%d got=%q want=%q", tc.typ, got, tc.want)
		}
	}
}

func ethernetUDPPacket(src, dst string, srcPort, dstPort uint16, ttl byte, payload []byte) []byte {
	ipLen := 20 + 8 + len(payload)
	b := make([]byte, 14+ipLen)
	copy(b[0:6], []byte{0, 1, 2, 3, 4, 5})
	copy(b[6:12], []byte{6, 7, 8, 9, 10, 11})
	binary.BigEndian.PutUint16(b[12:14], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = ttl
	ip[9] = 17
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return b
}
