package pcap

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/maxim/netdoctor/pkg/models"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	var asJSON bool
	var diagnosisPath string
	cmd := &cobra.Command{
		Use:   "pcap FILE",
		Short: "Analyze TCP reset evidence in a classic PCAP without attributing reset origin",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var analysis models.PCAPAnalysis
			var err error
			if diagnosisPath != "" {
				flows, intents, loadErr := loadProbeMetadata(diagnosisPath)
				if loadErr != nil {
					return loadErr
				}
				analysis, err = detection.AnalyzePCAPWithMetadata(args[0], flows, intents)
			} else {
				analysis, err = detection.AnalyzePCAP(args[0])
			}
			if err != nil {
				return err
			}
			if asJSON {
				data, err := json.MarshalIndent(analysis, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
				return nil
			}

			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "PCAP TCP RESET FORENSICS")
			fmt.Fprintf(out, "File: %s\n", analysis.Path)
			fmt.Fprintf(out, "Link type: %s (%d)\n", analysis.LinkTypeName, analysis.LinkType)
			fmt.Fprintf(out, "Packets parsed: %d; IPv4/TCP: %d; IPv4/UDP: %d; RST: %d; correlated RST: %d (exact=%d intent=%d); correlated UDP: %d; TTL-anomalous RST: %d\n", analysis.PacketsParsed, analysis.IPv4TCPPackets, analysis.IPv4UDPPackets, analysis.ResetCount, analysis.CorrelatedResets, analysis.ExactCorrelations, analysis.IntentCorrelations, analysis.CorrelatedUDP, analysis.TTLAnomalyCount)
			for i, event := range analysis.ResetEvents {
				fmt.Fprintf(out, "\nRST #%d %s %s:%d -> %s:%d\n", i+1, event.Timestamp, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort)
				fmt.Fprintf(out, "  TTL=%d baseline=%d samples=%d delta=%d anomaly=%v\n", event.TTL, event.BaselineTTL, event.BaselineSamples, event.TTLDelta, event.TTLAnomaly)
				fmt.Fprintf(out, "  SEQ=%d ACK=%d ACK-flag=%v relation=%s plausible=%v\n", event.Seq, event.Ack, event.AckFlag, event.SequenceRelation, event.SequencePlausible)
				fmt.Fprintf(out, "  Delay after last reverse-direction packet: %.3f ms\n", event.TriggerDelayMs)
				fmt.Fprintf(out, "  Attribution: %s\n", event.Attribution)
				if event.ProbeID != "" {
					fmt.Fprintf(out, "  Probe correlation: %s kind=%s label=%q match=%s\n", event.ProbeID, event.ProbeKind, event.ProbeLabel, event.FlowMatch)
				}
			}
			if len(analysis.UDPEvidence) > 0 {
				fmt.Fprintln(out, "\nCORRELATED UDP PROBE EVENTS")
				maxUDP := len(analysis.UDPEvidence)
				if maxUDP > 40 {
					maxUDP = 40
				}
				for _, event := range analysis.UDPEvidence[:maxUDP] {
					fmt.Fprintf(out, "  %s %s %s:%d -> %s:%d bytes=%d probe=%s kind=%s hint=%s\n", event.Timestamp, event.Direction, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.PayloadBytes, event.ProbeID, event.ProbeKind, event.ProtocolHint)
				}
				if len(analysis.UDPEvidence) > maxUDP {
					fmt.Fprintf(out, "  ... %d additional correlated UDP event(s) omitted; use --json for all events.\n", len(analysis.UDPEvidence)-maxUDP)
				}
			}

			fmt.Fprintf(out, "\nConclusion: %s\n", analysis.Conclusion)
			if len(analysis.Limitations) > 0 {
				fmt.Fprintln(out, "Limitations:")
				fmt.Fprintln(out, "  - "+strings.Join(analysis.Limitations, "\n  - "))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output PCAP analysis as JSON")
	cmd.Flags().StringVar(&diagnosisPath, "diagnosis", "", "diagnose --json file containing runtime flow/failed-intent metadata for conservative packet correlation")
	return cmd
}

func loadProbeMetadata(path string) ([]models.ProbeFlow, []models.ProbeIntent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read diagnosis JSON: %w", err)
	}
	var payload struct {
		State struct {
			DPI struct {
				PCAP *models.PCAPAnalysis `json:"pcap_analysis"`
			} `json:"dpi"`
		} `json:"state"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, nil, fmt.Errorf("parse diagnosis JSON: %w", err)
	}
	if payload.State.DPI.PCAP == nil {
		return nil, nil, fmt.Errorf("diagnosis JSON contains no state.dpi.pcap_analysis")
	}
	flows, intents := payload.State.DPI.PCAP.ProbeFlows, payload.State.DPI.PCAP.ProbeIntents
	if len(flows) == 0 && len(intents) == 0 {
		return nil, nil, fmt.Errorf("diagnosis JSON contains no runtime probe_flows/probe_intents; correlation metadata was not recorded")
	}
	return flows, intents, nil
}

func loadProbeFlows(path string) ([]models.ProbeFlow, error) {
	flows, _, err := loadProbeMetadata(path)
	return flows, err
}
