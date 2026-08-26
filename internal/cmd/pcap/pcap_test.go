package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

func TestLoadProbeFlows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnosis.json")
	payload := map[string]any{"state": map[string]any{"dpi": map[string]any{"pcap_analysis": models.PCAPAnalysis{ProbeFlows: []models.ProbeFlow{{ProbeID: "direct-000001", ProbeKind: "direct", Protocol: "tcp", LocalIP: "192.0.2.2", LocalPort: 50000, RemoteIP: "198.51.100.2", RemotePort: 443}}}}}}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	flows, err := loadProbeFlows(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 || flows[0].ProbeID != "direct-000001" {
		t.Fatalf("bad flows: %#v", flows)
	}
}

func TestLoadProbeFlowsRejectsMissingMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnosis.json")
	if err := os.WriteFile(path, []byte(`{"state":{"dpi":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProbeFlows(path); err == nil {
		t.Fatal("missing PCAP metadata accepted")
	}
}

func TestLoadProbeMetadataWithIntents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnosis.json")
	payload := map[string]any{"state": map[string]any{"dpi": map[string]any{"pcap_analysis": models.PCAPAnalysis{ProbeIntents: []models.ProbeIntent{{ProbeID: "direct-000002", ProbeKind: "direct", Protocol: "tcp", RemoteIP: "198.51.100.9", RemotePort: 443}}}}}}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	flows, intents, err := loadProbeMetadata(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 0 || len(intents) != 1 || intents[0].ProbeID != "direct-000002" {
		t.Fatalf("bad metadata flows=%#v intents=%#v", flows, intents)
	}
}

func TestCommandOfflineDiagnosisRestoresUDPProbeCorrelationWithoutSerializingPayload(t *testing.T) {
	base := time.Unix(1_700_010_000, 0).UTC()
	pcapPath := filepath.Join(t.TempDir(), "capture.pcap")
	var pcap bytes.Buffer
	writeTestPCAPGlobal(t, &pcap)
	payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc}
	writeTestPCAPPacket(t, &pcap, base, testEthernetUDP("192.0.2.2", "198.51.100.2", 50000, 443, payload))
	if err := os.WriteFile(pcapPath, pcap.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	diagnosisPath := filepath.Join(t.TempDir(), "diagnosis.json")
	flow := models.ProbeFlow{
		ProbeID: "quic-000001", ProbeKind: "quic", ProbeLabel: "control.test", Protocol: "udp",
		LocalIP: "192.0.2.2", LocalPort: 50000, RemoteIP: "198.51.100.2", RemotePort: 443,
		StartedAt: base.Add(-100 * time.Millisecond).Format(time.RFC3339Nano), EndedAt: base.Add(100 * time.Millisecond).Format(time.RFC3339Nano),
	}
	diagnosis, err := json.Marshal(map[string]any{"state": map[string]any{"dpi": map[string]any{"pcap_analysis": models.PCAPAnalysis{ProbeFlows: []models.ProbeFlow{flow}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(diagnosisPath, diagnosis, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := NewCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{pcapPath, "--diagnosis", diagnosisPath, "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("pcap command failed: %v\n%s", err, out.String())
	}

	if strings.Contains(out.String(), "raw_payload") || strings.Contains(out.String(), "qrvM") {
		t.Fatalf("raw UDP payload leaked into JSON: %s", out.String())
	}
	var analysis models.PCAPAnalysis
	if err := json.Unmarshal(out.Bytes(), &analysis); err != nil {
		t.Fatalf("parse command JSON: %v\n%s", err, out.String())
	}
	if analysis.IPv4UDPPackets != 1 || analysis.CorrelatedUDP != 1 || len(analysis.UDPEvidence) != 1 {
		t.Fatalf("unexpected UDP analysis: %#v", analysis)
	}
	e := analysis.UDPEvidence[0]
	if e.ProbeID != "quic-000001" || e.FlowMatch != "exact_udp_tuple_time" || e.Direction != "outbound" || e.ProtocolHint != "quic_initial" {
		t.Fatalf("offline UDP correlation lost semantics: %#v", e)
	}
}

func writeTestPCAPGlobal(t *testing.T, buf *bytes.Buffer) {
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
	for _, v := range []uint32{0, 0, 65535, 1} {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
}

func writeTestPCAPPacket(t *testing.T, buf *bytes.Buffer, ts time.Time, frame []byte) {
	t.Helper()
	for _, v := range []uint32{uint32(ts.Unix()), uint32(ts.Nanosecond() / 1000), uint32(len(frame)), uint32(len(frame))} {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := buf.Write(frame); err != nil {
		t.Fatal(err)
	}
}

func testEthernetUDP(src, dst string, srcPort, dstPort uint16, payload []byte) []byte {
	ipLen := 20 + 8 + len(payload)
	frame := make([]byte, 14+ipLen)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)
	return frame
}

func TestPCAPTextUsesRussianWhileJSONStaysCanonical(t *testing.T) {
	base := time.Unix(1_700_020_000, 0).UTC()
	pcapPath := filepath.Join(t.TempDir(), "capture.pcap")
	var data bytes.Buffer
	writeTestPCAPGlobal(t, &data)
	writeTestPCAPPacket(t, &data, base, testEthernetUDP("192.0.2.2", "198.51.100.2", 53000, 53, []byte{0x12, 0x34}))
	if err := os.WriteFile(pcapPath, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	ruCtx := i18n.WithLanguage(context.Background(), i18n.Russian)
	textCmd := NewCommand()
	var text bytes.Buffer
	textCmd.SetOut(&text)
	textCmd.SetErr(&text)
	textCmd.SetArgs([]string{pcapPath})
	if err := textCmd.ExecuteContext(ruCtx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ФОРЕНЗИКА TCP RESET В PCAP", "Файл:", "Разобрано пакетов:", "Вывод:", "Ограничения:"} {
		if !strings.Contains(text.String(), want) {
			t.Fatalf("Russian PCAP output missing %q:\n%s", want, text.String())
		}
	}

	jsonCmd := NewCommand()
	var out bytes.Buffer
	jsonCmd.SetOut(&out)
	jsonCmd.SetErr(&out)
	jsonCmd.SetArgs([]string{pcapPath, "--json"})
	if err := jsonCmd.ExecuteContext(ruCtx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Ограничения") || !strings.Contains(out.String(), "Packet capture parsed") {
		t.Fatalf("PCAP JSON must remain canonical English: %s", out.String())
	}
}
