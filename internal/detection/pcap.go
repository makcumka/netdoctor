package detection

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"time"

	"github.com/maxim/netdoctor/pkg/models"
)

const (
	linkTypeNull      = 0
	linkTypeEthernet  = 1
	linkTypeRawIPv4   = 101
	linkTypeLinuxSLL  = 113
	linkTypeLinuxSLL2 = 276
	tcpFlagFIN        = 0x01
	tcpFlagSYN        = 0x02
	tcpFlagRST        = 0x04
	tcpFlagACK        = 0x10
)

type pcapPacket struct {
	ts         time.Time
	srcIP      string
	dstIP      string
	srcPort    uint16
	dstPort    uint16
	ttl        int
	seq        uint32
	ack        uint32
	flags      uint8
	payloadLen int
}

func AnalyzePCAP(path string) (models.PCAPAnalysis, error) {
	return analyzePCAPPath(path, nil, nil)
}

// AnalyzePCAPWithFlows correlates packet observations with runtime probe socket
// metadata. Correlation is not attribution: a matched RST remains unattributed.
func AnalyzePCAPWithFlows(path string, flows []models.ProbeFlow) (models.PCAPAnalysis, error) {
	return analyzePCAPPath(path, flows, nil)
}

// AnalyzePCAPWithMetadata adds both exact established-flow correlation and weaker
// pre-connect intent correlation for dials that failed before net.Conn existed.
func AnalyzePCAPWithMetadata(path string, flows []models.ProbeFlow, intents []models.ProbeIntent) (models.PCAPAnalysis, error) {
	return analyzePCAPPath(path, flows, intents)
}

func analyzePCAPPath(path string, flows []models.ProbeFlow, intents []models.ProbeIntent) (models.PCAPAnalysis, error) {
	f, err := os.Open(path)
	if err != nil {
		return models.PCAPAnalysis{}, fmt.Errorf("open pcap: %w", err)
	}
	defer f.Close()

	analysis, err := analyzePCAPReader(f)
	if err != nil {
		return models.PCAPAnalysis{}, err
	}
	analysis.Path = path
	if len(flows) > 0 || len(intents) > 0 {
		analysis.ProbeFlows = append([]models.ProbeFlow(nil), flows...)
		analysis.ProbeIntents = append([]models.ProbeIntent(nil), intents...)
		total, exact, intent := correlateResetEventsWithIntents(analysis.ResetEvents, flows, intents)
		analysis.CorrelatedResets, analysis.ExactCorrelations, analysis.IntentCorrelations = total, exact, intent
		analysis.CorrelatedUDP = correlateUDPEvents(analysis.UDPEvidence, flows)
		correlated := analysis.UDPEvidence[:0]
		for _, event := range analysis.UDPEvidence {
			if event.ProbeID == "" {
				continue
			}
			event.RawPayload = nil
			correlated = append(correlated, event)
		}
		analysis.UDPEvidence = correlated
		analysis.Limitations = append(analysis.Limitations, "Exact probe correlation uses runtime TCP/UDP tuples plus time windows. Failed pre-connect TCP dials may receive weaker intent correlation only when a captured same-flow SYN exists and one remote-endpoint/time intent matches uniquely. Neither form identifies who generated a reset or who dropped a datagram.")
	} else {
		// Without runtime socket metadata there is no conservative way to associate
		// UDP datagrams with a specific active probe. Keep only the aggregate count.
		analysis.UDPEvidence = nil
	}
	return analysis, nil
}

func analyzePCAPReader(r io.Reader) (models.PCAPAnalysis, error) {
	var global [24]byte
	if _, err := io.ReadFull(r, global[:]); err != nil {
		return models.PCAPAnalysis{}, fmt.Errorf("read pcap global header: %w", err)
	}

	order, nanos, err := pcapByteOrder(global[:4])
	if err != nil {
		return models.PCAPAnalysis{}, err
	}
	if major := order.Uint16(global[4:6]); major != 2 {
		return models.PCAPAnalysis{}, fmt.Errorf("unsupported pcap major version %d", major)
	}
	linkType := order.Uint32(global[20:24])
	if !supportedLinkType(linkType) {
		return models.PCAPAnalysis{}, fmt.Errorf("unsupported pcap link type %d", linkType)
	}

	analysis := models.PCAPAnalysis{
		LinkType:     linkType,
		LinkTypeName: linkTypeName(linkType),
		Conclusion:   "Packet capture parsed. TCP resets, if present, remain unattributed; TTL or SEQ/ACK anomalies are supporting observations only and are not proof of middlebox injection.",
		Limitations: []string{
			"Only classic PCAP with IPv4 TCP/UDP is analyzed; IPv6 and PCAP-NG are not correlated by this parser.",
			"Endpoint/load-balancer resets can legitimately differ in TTL and sequence behavior.",
			"TTL anomaly labelling requires at least two earlier non-RST packets from the exact same TCP 4-tuple; this reduces noise but still does not establish origin.",
			"A forged-reset claim requires controlled endpoint baselines and an independently validated attribution model.",
		},
	}

	var packets []pcapPacket
	for {
		var ph [16]byte
		_, err := io.ReadFull(r, ph[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			analysis.TruncatedPackets++
			break
		}
		if err != nil {
			return analysis, fmt.Errorf("read pcap packet header: %w", err)
		}
		sec := order.Uint32(ph[0:4])
		frac := order.Uint32(ph[4:8])
		incl := order.Uint32(ph[8:12])
		if incl > 16<<20 {
			return analysis, fmt.Errorf("unreasonable captured packet size %d", incl)
		}
		data := make([]byte, incl)
		if _, err := io.ReadFull(r, data); err != nil {
			analysis.TruncatedPackets++
			break
		}
		analysis.PacketsParsed++
		nsec := int64(frac) * 1000
		if nanos {
			nsec = int64(frac)
		}
		packetTime := time.Unix(int64(sec), nsec)
		if pkt, ok := decodeIPv4TCP(data, linkType, packetTime); ok {
			analysis.IPv4TCPPackets++
			packets = append(packets, pkt)
			continue
		}
		if udp, ok := decodeIPv4UDP(data, linkType, packetTime); ok {
			analysis.IPv4UDPPackets++
			analysis.UDPEvidence = append(analysis.UDPEvidence, udp)
			continue
		}
		analysis.UnsupportedPackets++
	}

	analysis.ResetEvents = analyzeResetPackets(packets)
	analysis.ResetCount = len(analysis.ResetEvents)
	for _, event := range analysis.ResetEvents {
		if event.TTLAnomaly {
			analysis.TTLAnomalyCount++
		}
	}
	return analysis, nil
}

func pcapByteOrder(magic []byte) (binary.ByteOrder, bool, error) {
	if len(magic) != 4 {
		return nil, false, fmt.Errorf("invalid pcap magic length")
	}
	switch [4]byte{magic[0], magic[1], magic[2], magic[3]} {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}:
		return binary.LittleEndian, false, nil
	case [4]byte{0xa1, 0xb2, 0xc3, 0xd4}:
		return binary.BigEndian, false, nil
	case [4]byte{0x4d, 0x3c, 0xb2, 0xa1}:
		return binary.LittleEndian, true, nil
	case [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
		return binary.BigEndian, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported capture format/magic %x (PCAP-NG is not supported by this parser)", magic)
	}
}

func supportedLinkType(linkType uint32) bool {
	switch linkType {
	case linkTypeNull, linkTypeEthernet, linkTypeRawIPv4, linkTypeLinuxSLL, linkTypeLinuxSLL2:
		return true
	default:
		return false
	}
}

func linkTypeName(linkType uint32) string {
	switch linkType {
	case linkTypeNull:
		return "NULL/loopback"
	case linkTypeEthernet:
		return "Ethernet"
	case linkTypeRawIPv4:
		return "Raw IP"
	case linkTypeLinuxSLL:
		return "Linux cooked v1"
	case linkTypeLinuxSLL2:
		return "Linux cooked v2"
	default:
		return "unknown"
	}
}

func decodeIPv4TCP(data []byte, linkType uint32, ts time.Time) (pcapPacket, bool) {
	offset, ok := ipv4Offset(data, linkType)
	if !ok || len(data) < offset+20 {
		return pcapPacket{}, false
	}
	ip := data[offset:]
	if ip[0]>>4 != 4 {
		return pcapPacket{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl || ip[9] != 6 {
		return pcapPacket{}, false
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total < ihl+20 {
		return pcapPacket{}, false
	}
	if total > len(ip) {
		total = len(ip)
	}
	tcp := ip[ihl:total]
	if len(tcp) < 20 {
		return pcapPacket{}, false
	}
	tcpHeaderLen := int(tcp[12]>>4) * 4
	if tcpHeaderLen < 20 || len(tcp) < tcpHeaderLen {
		return pcapPacket{}, false
	}
	return pcapPacket{
		ts:         ts,
		srcIP:      net.IP(ip[12:16]).String(),
		dstIP:      net.IP(ip[16:20]).String(),
		srcPort:    binary.BigEndian.Uint16(tcp[0:2]),
		dstPort:    binary.BigEndian.Uint16(tcp[2:4]),
		ttl:        int(ip[8]),
		seq:        binary.BigEndian.Uint32(tcp[4:8]),
		ack:        binary.BigEndian.Uint32(tcp[8:12]),
		flags:      tcp[13],
		payloadLen: len(tcp) - tcpHeaderLen,
	}, true
}

func decodeIPv4UDP(data []byte, linkType uint32, ts time.Time) (models.UDPProbeEvidence, bool) {
	offset, ok := ipv4Offset(data, linkType)
	if !ok || len(data) < offset+20 {
		return models.UDPProbeEvidence{}, false
	}
	ip := data[offset:]
	if ip[0]>>4 != 4 {
		return models.UDPProbeEvidence{}, false
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+8 || ip[9] != 17 {
		return models.UDPProbeEvidence{}, false
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total < ihl+8 {
		return models.UDPProbeEvidence{}, false
	}
	if total > len(ip) {
		total = len(ip)
	}
	udp := ip[ihl:total]
	if len(udp) < 8 {
		return models.UDPProbeEvidence{}, false
	}
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < 8 {
		return models.UDPProbeEvidence{}, false
	}
	if udpLen > len(udp) {
		udpLen = len(udp)
	}
	payload := append([]byte(nil), udp[8:udpLen]...)
	return models.UDPProbeEvidence{
		Timestamp: ts.UTC().Format(time.RFC3339Nano),
		SrcIP:     net.IP(ip[12:16]).String(), DstIP: net.IP(ip[16:20]).String(),
		SrcPort: binary.BigEndian.Uint16(udp[0:2]), DstPort: binary.BigEndian.Uint16(udp[2:4]),
		PayloadBytes: len(payload), RawPayload: payload,
	}, true
}

func ipv4Offset(data []byte, linkType uint32) (int, bool) {
	switch linkType {
	case linkTypeRawIPv4:
		return 0, len(data) >= 1 && data[0]>>4 == 4
	case linkTypeNull:
		if len(data) < 4 {
			return 0, false
		}
		// DLT_NULL uses host byte order. Accept the common AF_INET encodings.
		familyLE := binary.LittleEndian.Uint32(data[:4])
		familyBE := binary.BigEndian.Uint32(data[:4])
		return 4, familyLE == 2 || familyBE == 2
	case linkTypeLinuxSLL:
		if len(data) < 16 || binary.BigEndian.Uint16(data[14:16]) != 0x0800 {
			return 0, false
		}
		return 16, true
	case linkTypeLinuxSLL2:
		if len(data) < 20 || binary.BigEndian.Uint16(data[0:2]) != 0x0800 {
			return 0, false
		}
		return 20, true
	case linkTypeEthernet:
		if len(data) < 14 {
			return 0, false
		}
		offset := 14
		etherType := binary.BigEndian.Uint16(data[12:14])
		for etherType == 0x8100 || etherType == 0x88a8 {
			if len(data) < offset+4 {
				return 0, false
			}
			etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4
		}
		return offset, etherType == 0x0800
	default:
		return 0, false
	}
}

func analyzeResetPackets(packets []pcapPacket) []models.TCPResetEvidence {
	var out []models.TCPResetEvidence
	for i, reset := range packets {
		if reset.flags&tcpFlagRST == 0 {
			continue
		}
		event := models.TCPResetEvidence{
			Timestamp:   reset.ts.UTC().Format(time.RFC3339Nano),
			SrcIP:       reset.srcIP,
			DstIP:       reset.dstIP,
			SrcPort:     reset.srcPort,
			DstPort:     reset.dstPort,
			TTL:         reset.ttl,
			Seq:         reset.seq,
			Ack:         reset.ack,
			AckFlag:     reset.flags&tcpFlagACK != 0,
			Attribution: "unattributed",
		}

		var ttls []int
		// Baseline only from earlier non-RST packets in the exact same 4-tuple.
		// Using packets after the reset, another client port, or only a single sample can
		// manufacture a misleading TTL "anomaly" on load-balanced/CDN traffic.
		for j := 0; j < i; j++ {
			pkt := packets[j]
			if pkt.flags&tcpFlagRST == 0 &&
				pkt.srcIP == reset.srcIP && pkt.dstIP == reset.dstIP &&
				pkt.srcPort == reset.srcPort && pkt.dstPort == reset.dstPort {
				ttls = append(ttls, pkt.ttl)
			}
		}
		for j := 0; j < i; j++ {
			pkt := packets[j]
			if pkt.flags&tcpFlagSYN != 0 && sameTCPConnection(pkt, reset) {
				event.PriorSYNObserved = true
				break
			}
		}

		if len(ttls) > 0 {
			event.BaselineTTL = medianInt(ttls)
			event.BaselineSamples = len(ttls)
			event.TTLDelta = absInt(reset.ttl - event.BaselineTTL)
			// Require at least two same-flow endpoint packets before even labelling a TTL
			// difference an anomaly. It still remains supporting evidence only.
			event.TTLAnomaly = event.BaselineSamples >= 2 && event.TTLDelta >= 5
		}

		for j := i - 1; j >= 0; j-- {
			trigger := packets[j]
			if trigger.srcIP != reset.dstIP || trigger.dstIP != reset.srcIP || trigger.srcPort != reset.dstPort || trigger.dstPort != reset.srcPort {
				continue
			}
			delay := reset.ts.Sub(trigger.ts)
			if delay >= 0 {
				event.TriggerDelayMs = float64(delay) / float64(time.Millisecond)
			}
			event.SequenceRelation, event.SequencePlausible = compareResetSequence(reset, trigger)
			break
		}
		out = append(out, event)
	}
	return out
}

func correlateUDPEvents(events []models.UDPProbeEvidence, flows []models.ProbeFlow) int {
	count := 0
	for i := range events {
		ts, err := time.Parse(time.RFC3339Nano, events[i].Timestamp)
		if err != nil {
			continue
		}
		type candidate struct {
			flow      models.ProbeFlow
			direction string
		}
		var matches []candidate
		for _, flow := range flows {
			if flow.Protocol != "udp" || !flowContainsTime(flow, ts) {
				continue
			}
			if direction, ok := udpFlowDirection(flow, events[i]); ok {
				matches = append(matches, candidate{flow: flow, direction: direction})
			}
		}
		if len(matches) != 1 {
			continue
		}
		m := matches[0]
		events[i].Direction = m.direction
		events[i].ProbeID, events[i].ProbeKind, events[i].ProbeLabel = m.flow.ProbeID, m.flow.ProbeKind, m.flow.ProbeLabel
		events[i].FlowMatch = "exact_udp_tuple_time"
		events[i].ProtocolHint = udpProtocolHint(m.flow.ProbeKind, events[i].RawPayload)
		count++
	}
	return count
}

func udpFlowDirection(flow models.ProbeFlow, event models.UDPProbeEvidence) (string, bool) {
	localMatches := func(ip string) bool { return flow.LocalIP == "" || flow.LocalIP == "0.0.0.0" || flow.LocalIP == ip }
	if event.SrcPort == flow.LocalPort && event.DstIP == flow.RemoteIP && event.DstPort == flow.RemotePort && localMatches(event.SrcIP) {
		return "outbound", true
	}
	if event.SrcIP == flow.RemoteIP && event.SrcPort == flow.RemotePort && event.DstPort == flow.LocalPort && localMatches(event.DstIP) {
		return "inbound", true
	}
	return "", false
}

func udpProtocolHint(kind string, payload []byte) string {
	switch kind {
	case "dns_udp":
		return "dns_datagram"
	case "quic":
		if len(payload) >= 5 && payload[0]&0xc0 == 0xc0 {
			version := binary.BigEndian.Uint32(payload[1:5])
			if version == 0 {
				return "quic_version_negotiation"
			}
			if payload[0]&0x30 == 0 {
				return "quic_initial"
			}
			return "quic_long_header"
		}
		return "quic_packet"
	case "wireguard":
		if len(payload) >= 4 {
			switch binary.LittleEndian.Uint32(payload[:4]) {
			case 1:
				return "wireguard_handshake_initiation"
			case 2:
				return "wireguard_handshake_response"
			case 3:
				return "wireguard_cookie_reply"
			case 4:
				return "wireguard_transport_data"
			}
		}
		return "wireguard_datagram"
	default:
		return "udp_datagram"
	}
}

func correlateResetEvents(events []models.TCPResetEvidence, flows []models.ProbeFlow) int {
	total, _, _ := correlateResetEventsWithIntents(events, flows, nil)
	return total
}

func correlateResetEventsWithIntents(events []models.TCPResetEvidence, flows []models.ProbeFlow, intents []models.ProbeIntent) (total, exact, intentCount int) {
	for i := range events {
		eventTime, err := time.Parse(time.RFC3339Nano, events[i].Timestamp)
		if err != nil {
			continue
		}
		var matches []models.ProbeFlow
		for _, flow := range flows {
			if flow.Protocol == "tcp" && flowMatchesReset(flow, events[i]) && flowContainsTime(flow, eventTime) {
				matches = append(matches, flow)
			}
		}
		if len(matches) == 1 {
			match := matches[0]
			events[i].ProbeID, events[i].ProbeKind, events[i].ProbeLabel = match.ProbeID, match.ProbeKind, match.ProbeLabel
			events[i].FlowMatch = "exact_4tuple_time"
			total++
			exact++
			continue
		}
		if len(matches) > 1 || !events[i].PriorSYNObserved {
			continue
		}

		var intentMatches []models.ProbeIntent
		for _, candidate := range intents {
			if candidate.Protocol != "tcp" || candidate.RemoteIP != events[i].SrcIP || candidate.RemotePort != events[i].SrcPort || !intentContainsTime(candidate, eventTime) {
				continue
			}
			intentMatches = append(intentMatches, candidate)
		}
		if len(intentMatches) != 1 {
			continue
		}
		match := intentMatches[0]
		events[i].ProbeID, events[i].ProbeKind, events[i].ProbeLabel = match.ProbeID, match.ProbeKind, match.ProbeLabel
		events[i].FlowMatch = "unique_remote_intent_syn_time"
		total++
		intentCount++
	}
	return total, exact, intentCount
}

func sameTCPConnection(a, b pcapPacket) bool {
	direct := a.srcIP == b.srcIP && a.dstIP == b.dstIP && a.srcPort == b.srcPort && a.dstPort == b.dstPort
	reverse := a.srcIP == b.dstIP && a.dstIP == b.srcIP && a.srcPort == b.dstPort && a.dstPort == b.srcPort
	return direct || reverse
}

func intentContainsTime(intent models.ProbeIntent, eventTime time.Time) bool {
	start, err := time.Parse(time.RFC3339Nano, intent.StartedAt)
	if err != nil {
		return false
	}
	end, err := time.Parse(time.RFC3339Nano, intent.EndedAt)
	if err != nil {
		return false
	}
	return !eventTime.Before(start.Add(-50*time.Millisecond)) && !eventTime.After(end.Add(500*time.Millisecond))
}

func flowMatchesReset(flow models.ProbeFlow, event models.TCPResetEvidence) bool {
	direct := flow.LocalIP == event.SrcIP && flow.RemoteIP == event.DstIP && flow.LocalPort == event.SrcPort && flow.RemotePort == event.DstPort
	reverse := flow.RemoteIP == event.SrcIP && flow.LocalIP == event.DstIP && flow.RemotePort == event.SrcPort && flow.LocalPort == event.DstPort
	return direct || reverse
}

func flowContainsTime(flow models.ProbeFlow, eventTime time.Time) bool {
	start, err := time.Parse(time.RFC3339Nano, flow.StartedAt)
	if err != nil {
		return false
	}
	// A small end grace covers a reset emitted as Close() completes. Exact 4-tuple
	// matching remains mandatory, and multiple matching windows are treated as ambiguous.
	if eventTime.Before(start.Add(-50 * time.Millisecond)) {
		return false
	}
	if flow.EndedAt == "" {
		return true
	}
	end, err := time.Parse(time.RFC3339Nano, flow.EndedAt)
	if err != nil {
		return false
	}
	return !eventTime.After(end.Add(500 * time.Millisecond))
}

func compareResetSequence(reset, trigger pcapPacket) (string, bool) {
	advance := uint32(trigger.payloadLen)
	if trigger.flags&tcpFlagSYN != 0 {
		advance++
	}
	if trigger.flags&tcpFlagFIN != 0 {
		advance++
	}
	if reset.flags&tcpFlagACK != 0 {
		expected := trigger.seq + advance
		if reset.ack == expected {
			return "RST ACK matches end of last outbound segment", true
		}
		return fmt.Sprintf("RST ACK differs from last outbound end by %d", int32(reset.ack-expected)), false
	}
	if trigger.flags&tcpFlagACK != 0 && reset.seq == trigger.ack {
		return "RST SEQ matches last outbound ACK", true
	}
	return "no simple SEQ/ACK match to the last outbound segment", false
}

func medianInt(values []int) int {
	copyValues := append([]int(nil), values...)
	sort.Ints(copyValues)
	return copyValues[len(copyValues)/2]
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
