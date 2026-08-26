package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSchemaV2UsesObservationNamesInsteadOfCensorshipClaims(t *testing.T) {
	state := NetworkState{DPI: DPIState{
		DifferentialSignalObserved: true,
		DirectProbes:               []DirectServiceProbe{{Domain: "example.test", Status: "TCP_TIMEOUT", EndToEndFailed: true, FailureInterpretation: "TCP failed; attribution unknown"}},
	}}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{`"differential_signal_observed":true`, `"end_to_end_failed":true`, `"failure_interpretation":"TCP failed; attribution unknown"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("schema missing %s: %s", want, text)
		}
	}
	for _, legacy := range []string{`"detected":`, `"blocked":`, `"block_reason":`} {
		if strings.Contains(text, legacy) {
			t.Fatalf("ambiguous legacy field %s returned in schema v2: %s", legacy, text)
		}
	}
}

func TestProbeFlowRawUDPPayloadIsNeverSerialized(t *testing.T) {
	analysis := PCAPAnalysis{UDPEvidence: []UDPProbeEvidence{{ProbeID: "quic-1", ProbeKind: "quic", ProtocolHint: "quic_initial", RawPayload: []byte{0xde, 0xad, 0xbe, 0xef}}}}
	data, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "raw_payload") || strings.Contains(text, "3q2+7w") {
		t.Fatalf("raw packet payload leaked into JSON: %s", text)
	}
	if !strings.Contains(text, `"protocol_hint":"quic_initial"`) {
		t.Fatalf("safe protocol hint missing: %s", text)
	}
}
