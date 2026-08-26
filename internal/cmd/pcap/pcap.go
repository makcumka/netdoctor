package pcap

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/maxim/netdoctor/pkg/models"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/internal/i18n"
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
			fmt.Fprintln(out, i18n.T(cmd.Context(), "PCAP TCP RESET FORENSICS", "ФОРЕНЗИКА TCP RESET В PCAP"))
			fmt.Fprintf(out, i18n.T(cmd.Context(), "File: %s\n", "Файл: %s\n"), analysis.Path)
			fmt.Fprintf(out, i18n.T(cmd.Context(), "Link type: %s (%d)\n", "Тип канала: %s (%d)\n"), analysis.LinkTypeName, analysis.LinkType)
			fmt.Fprintf(out, i18n.T(cmd.Context(), "Packets parsed: %d; IPv4/TCP: %d; IPv4/UDP: %d; RST: %d; correlated RST: %d (exact=%d intent=%d); correlated UDP: %d; TTL-anomalous RST: %d\n", "Разобрано пакетов: %d; IPv4/TCP: %d; IPv4/UDP: %d; RST: %d; сопоставлено RST: %d (exact=%d intent=%d); сопоставлено UDP: %d; RST с TTL-аномалией: %d\n"), analysis.PacketsParsed, analysis.IPv4TCPPackets, analysis.IPv4UDPPackets, analysis.ResetCount, analysis.CorrelatedResets, analysis.ExactCorrelations, analysis.IntentCorrelations, analysis.CorrelatedUDP, analysis.TTLAnomalyCount)
			for i, event := range analysis.ResetEvents {
				fmt.Fprintf(out, "\nRST #%d %s %s:%d -> %s:%d\n", i+1, event.Timestamp, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort)
				fmt.Fprintf(out, "  TTL=%d baseline=%d samples=%d delta=%d anomaly=%v\n", event.TTL, event.BaselineTTL, event.BaselineSamples, event.TTLDelta, event.TTLAnomaly)
				fmt.Fprintf(out, "  SEQ=%d ACK=%d ACK-flag=%v relation=%s plausible=%v\n", event.Seq, event.Ack, event.AckFlag, event.SequenceRelation, event.SequencePlausible)
				fmt.Fprintf(out, i18n.T(cmd.Context(), "  Delay after last reverse-direction packet: %.3f ms\n", "  Задержка после последнего пакета обратного направления: %.3f мс\n"), event.TriggerDelayMs)
				fmt.Fprintf(out, i18n.T(cmd.Context(), "  Attribution: %s\n", "  Атрибуция: %s\n"), event.Attribution)
				if event.ProbeID != "" {
					fmt.Fprintf(out, i18n.T(cmd.Context(), "  Probe correlation: %s kind=%s label=%q match=%s\n", "  Сопоставление с пробой: %s kind=%s label=%q match=%s\n"), event.ProbeID, event.ProbeKind, event.ProbeLabel, event.FlowMatch)
				}
			}
			if len(analysis.UDPEvidence) > 0 {
				fmt.Fprintln(out, i18n.T(cmd.Context(), "\nCORRELATED UDP PROBE EVENTS", "\nСОПОСТАВЛЕННЫЕ СОБЫТИЯ UDP-ПРОБ"))
				maxUDP := len(analysis.UDPEvidence)
				if maxUDP > 40 {
					maxUDP = 40
				}
				for _, event := range analysis.UDPEvidence[:maxUDP] {
					fmt.Fprintf(out, "  %s %s %s:%d -> %s:%d bytes=%d probe=%s kind=%s hint=%s\n", event.Timestamp, event.Direction, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.PayloadBytes, event.ProbeID, event.ProbeKind, event.ProtocolHint)
				}
				if len(analysis.UDPEvidence) > maxUDP {
					fmt.Fprintf(out, i18n.T(cmd.Context(), "  ... %d additional correlated UDP event(s) omitted; use --json for all events.\n", "  ... пропущено ещё %d сопоставленных UDP-событий; используйте --json для полного списка.\n"), len(analysis.UDPEvidence)-maxUDP)
				}
			}

			fmt.Fprintf(out, i18n.T(cmd.Context(), "\nConclusion: %s\n", "\nВывод: %s\n"), localizePCAPText(cmd.Context(), analysis.Conclusion))
			if len(analysis.Limitations) > 0 {
				fmt.Fprintln(out, i18n.T(cmd.Context(), "Limitations:", "Ограничения:"))
				fmt.Fprintln(out, "  - "+strings.Join(localizePCAPTexts(cmd.Context(), analysis.Limitations), "\n  - "))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output PCAP analysis as JSON")
	cmd.Flags().StringVar(&diagnosisPath, "diagnosis", "", "diagnose --json file containing runtime flow/failed-intent metadata for conservative packet correlation")
	return cmd
}

func localizePCAPTexts(ctx context.Context, values []string) []string {
	if !i18n.IsRussian(ctx) {
		return values
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = localizePCAPText(ctx, value)
	}
	return out
}

func localizePCAPText(ctx context.Context, text string) string {
	if !i18n.IsRussian(ctx) {
		return text
	}
	switch text {
	case "Packet capture parsed. TCP resets, if present, remain unattributed; TTL or SEQ/ACK anomalies are supporting observations only and are not proof of middlebox injection.":
		return "Packet capture разобран. TCP reset, если они есть, остаются неатрибутированными; аномалии TTL или SEQ/ACK являются лишь дополнительными наблюдениями и не доказывают инъекцию middlebox."
	case "Only classic PCAP with IPv4 TCP/UDP is analyzed; IPv6 and PCAP-NG are not correlated by this parser.":
		return "Анализируется только classic PCAP с IPv4 TCP/UDP; IPv6 и PCAP-NG этим parser не сопоставляются."
	case "Endpoint/load-balancer resets can legitimately differ in TTL and sequence behavior.":
		return "Reset от endpoint/load-balancer могут законно отличаться по TTL и поведению sequence."
	case "TTL anomaly labelling requires at least two earlier non-RST packets from the exact same TCP 4-tuple; this reduces noise but still does not establish origin.":
		return "Для пометки TTL-аномалии нужны минимум два более ранних non-RST пакета из того же TCP 4-tuple; это снижает шум, но всё равно не определяет источник."
	case "A forged-reset claim requires controlled endpoint baselines and an independently validated attribution model.":
		return "Утверждение о forged reset требует контролируемых baseline endpoint и независимо проверенной модели атрибуции."
	case "Exact probe correlation uses runtime TCP/UDP tuples plus time windows. Failed pre-connect TCP dials may receive weaker intent correlation only when a captured same-flow SYN exists and one remote-endpoint/time intent matches uniquely. Neither form identifies who generated a reset or who dropped a datagram.":
		return "Точное сопоставление проб использует runtime TCP/UDP tuples и временные окна. Неуспешный TCP dial до connect может получить только более слабое intent-сопоставление, если захвачен SYN того же потока и однозначно совпадает один remote-endpoint/time intent. Ни один вариант не определяет, кто создал reset или отбросил datagram."
	default:
		return text
	}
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
