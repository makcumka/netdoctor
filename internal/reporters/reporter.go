package reporters

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/muesli/reflow/wordwrap"

	"github.com/charmbracelet/lipgloss"
	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

var (
	styleOK           = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	styleWarn         = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	styleError        = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	styleHeaderText   = lipgloss.NewStyle().Bold(true).Underline(true)
	styleDiagnosisBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("63")).Padding(0, 2).MarginTop(1)
	styleSubHeader    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("99"))
)

type CLIReporter struct{}

func NewCLIReporter() *CLIReporter { return &CLIReporter{} }

func (r *CLIReporter) Report(ctx context.Context, state *models.NetworkState, results []models.CheckResult, diagnosis models.Diagnosis, isJSON bool, verbose bool) error {
	expertMode := state.Metadata != nil && state.Metadata["expert_mode"] == "true"
	if isJSON {
		payload := map[string]interface{}{"schema_version": "2", "state": state, "results": results, "diagnosis": diagnosis}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}

	fmt.Println("\n" + styleHeaderText.Render(i18n.T(ctx, "NETWORK DIAGNOSIS REPORT", "ОТЧЁТ О ДИАГНОСТИКЕ СЕТИ")) + "\n")
	for _, res := range results {
		status := styleOK.Render("[OK]")
		if res.Status == models.StatusWarn {
			status = styleWarn.Render("[WARN]")
		}
		if res.Status == models.StatusError {
			status = styleError.Render("[ERROR]")
		}
		fmt.Printf("%s %-24s %s\n", status, res.Name+":", res.Message)
	}

	r.reportMeasurementQuality(ctx, state)

	var box strings.Builder
	primary := diagnosis.PrimaryCause
	box.WriteString("\n" + styleSubHeader.Render(i18n.T(ctx, "PRIMARY HYPOTHESIS:", "ОСНОВНАЯ ГИПОТЕЗА:")) + "\n")
	box.WriteString(fmt.Sprintf("%s %s\n", lipgloss.NewStyle().Bold(true).Render(i18n.T(ctx, "TITLE:", "НАЗВАНИЕ:")), primary.Title))
	box.WriteString(lipgloss.NewStyle().Bold(true).Render(i18n.T(ctx, "INTERPRETATION:", "ИНТЕРПРЕТАЦИЯ:")) + "\n" + indentWrapped(primary.RootCause, "  ", 96) + "\n")
	box.WriteString(fmt.Sprintf(i18n.T(ctx, "%s %.1f (rule ordering only; not a probability)\n", "%s %.1f (только порядок правил; не вероятность)\n"), lipgloss.NewStyle().Bold(true).Render(i18n.T(ctx, "RULE-RANK SCORE:", "РЕЙТИНГ ПРАВИЛ:")), diagnosis.EvidenceScore))
	box.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render(i18n.T(ctx, "EXPLANATION:", "ОБЪЯСНЕНИЕ:")) + "\n" + indentWrapped(strings.TrimSpace(diagnosis.Explanation), "  ", 96) + "\n")
	if len(primary.FixSuggestions) > 0 {
		box.WriteString("\n" + lipgloss.NewStyle().Bold(true).Render(i18n.T(ctx, "NEXT CHECKS / MITIGATIONS:", "СЛЕДУЮЩИЕ ПРОВЕРКИ / МЕРЫ:")) + "\n")
		for _, suggestion := range primary.FixSuggestions {
			box.WriteString(indentWrapped(suggestion, "  • ", 96) + "\n")
		}
	}
	if len(diagnosis.SecondaryCauses) > 0 {
		box.WriteString("\n" + styleSubHeader.Render(i18n.T(ctx, "SECONDARY HYPOTHESES:", "ВТОРИЧНЫЕ ГИПОТЕЗЫ:")) + "\n")
		for _, cause := range diagnosis.SecondaryCauses {
			box.WriteString(fmt.Sprintf(i18n.T(ctx, "  • %s (evidence score %.1f)\n", "  • %s (рейтинг свидетельств %.1f)\n"), cause.Title, cause.Score))
		}
	}
	fmt.Println(styleDiagnosisBox.Render(box.String()))

	if state.DPI.DifferentialSignalObserved || verbose || expertMode {
		r.reportDPIAnalysis(ctx, state)
	}
	if expertMode {
		r.reportExpertMode(ctx, state)
	} else if verbose {
		r.reportPlatformDetails(ctx, state)
	}
	return nil
}

func (r *CLIReporter) reportMeasurementQuality(ctx context.Context, state *models.NetworkState) {
	q := state.Measurement
	if q.Grade == "" {
		return
	}
	grade := styleWarn.Render(q.Grade)
	if q.Grade == "A" {
		grade = styleOK.Render(q.Grade)
	}
	if q.Grade == "D" {
		grade = styleError.Render(q.Grade)
	}
	fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "MEASUREMENT QUALITY:", "КАЧЕСТВО ИЗМЕРЕНИЯ:")))
	fmt.Printf(i18n.T(ctx, "  Grade %s — measurement setup quality, not censorship probability.\n", "  Оценка %s — качество конфигурации измерения, а не вероятность цензуры.\n"), grade)
	fmt.Printf(i18n.T(ctx, "  Path evidence: interface-bound=%v interface-observed=%v local-interception-possible=%v\n", "  Свидетельства пути: interface-bound=%v interface-observed=%v local-interception-possible=%v\n"), q.InterfaceBound, q.InterfaceObserved, q.LocalInterceptionPossible)
	fmt.Printf(i18n.T(ctx, "  Controls: DoH-min=%d UDP53-reliable=%v QUIC=%d/%d WireGuard=%d/%d\n", "  Контроли: DoH-min=%d UDP53-reliable=%v QUIC=%d/%d WireGuard=%d/%d\n"), q.DNSHTTPSControlsMin, q.UDPControlReliable, q.QUICControlsSuccessful, q.QUICControlsTotal, q.WireGuardControlsSuccessful, q.WireGuardControlsTotal)
	fmt.Printf(i18n.T(ctx, "  Repeatability: %d/%d probe groups consistent (%.0f%% observed repeatability).\n", "  Повторяемость: %d/%d групп проб согласованы (наблюдаемая повторяемость %.0f%%).\n"), q.ConsistentProbeGroups, q.ProbeGroupsEvaluated, q.ConsistencyRatio*100)
	if len(q.Limitations) > 0 {
		fmt.Println(i18n.T(ctx, "  Limitations:", "  Ограничения:"))
		for _, limitation := range q.Limitations {
			fmt.Println("    • " + limitation)
		}
	}
}

func indentWrapped(text, prefix string, width int) string {
	if width <= len(prefix)+8 {
		return prefix + text
	}
	wrapped := wordwrap.String(text, width-len(prefix))
	return prefix + strings.ReplaceAll(wrapped, "\n", "\n"+strings.Repeat(" ", len(prefix)))
}

func (r *CLIReporter) reportDPIAnalysis(ctx context.Context, state *models.NetworkState) {
	fmt.Println("\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("39")).Bold(true).Render(i18n.T(ctx, "=== DPI & CENSORSHIP MEASUREMENT (OBSERVATIONS + DIFFERENTIAL INFERENCE) ===", "=== ИЗМЕРЕНИЕ DPI И ЦЕНЗУРЫ (НАБЛЮДЕНИЯ + ДИФФЕРЕНЦИАЛЬНЫЕ ВЫВОДЫ) ===")))
	if state.DPI.Interface != "" {
		fmt.Printf("\n%s %s\n", styleSubHeader.Render(i18n.T(ctx, "REQUESTED EGRESS INTERFACE:", "ЗАПРОШЕННЫЙ ИСХОДЯЩИЙ ИНТЕРФЕЙС:")), state.DPI.Interface)
	}
	if state.DPI.EgressNote != "" {
		fmt.Printf("%s %s\n", styleSubHeader.Render(i18n.T(ctx, "EGRESS BINDING:", "ПРИВЯЗКА ИСХОДЯЩЕГО ТРАФИКА:")), state.DPI.EgressNote)
	}
	if state.DPI.PathVerification != "" {
		pathText := state.DPI.PathVerification
		if state.DPI.LocalInterceptionPossible {
			pathText += i18n.T(ctx, " (local interception/policy routing still possible; ISP path not fully attributable)", " (локальный перехват/policy routing всё ещё возможен; путь провайдера нельзя полностью атрибутировать)")
		}
		fmt.Printf("%s %s\n", styleSubHeader.Render(i18n.T(ctx, "EGRESS PATH EVIDENCE:", "СВИДЕТЕЛЬСТВА ИСХОДЯЩЕГО ПУТИ:")), pathText)
	}
	if state.Metadata != nil && state.Metadata["pcap_path"] != "" {
		fmt.Printf("%s %s\n", styleSubHeader.Render(i18n.T(ctx, "RAW PACKET CAPTURE:", "RAW PACKET CAPTURE:")), state.Metadata["pcap_path"])
	}
	if state.DPI.Summary != "" {
		fmt.Printf("\n%s %s\n", styleSubHeader.Render(i18n.T(ctx, "SUMMARY:", "СВОДКА:")), state.DPI.Summary)
	}

	fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "INFERENCE SIGNALS:", "СИГНАЛЫ ВЫВОДОВ:")))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "Plaintext DNS answer interference", "Искажение ответов обычного DNS"), boolSignal(ctx, state.DPI.DNSAnswerInterference, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "Strict blanket L3 whitelist", "Строгий общий L3 whitelist"), styleOK.Render(i18n.T(ctx, "NOT INFERRED BY THIS TEST DESIGN", "НЕ ВЫВОДИТСЯ ЭТИМ ДИЗАЙНОМ ТЕСТА")))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "Selective IP/prefix interference", "Выборочное вмешательство IP/префиксов"), boolSignal(ctx, state.DPI.SelectiveIPFiltering, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "Destination-context TLS", "TLS в контексте назначения"), boolSignal(ctx, state.DPI.ContextualTLSInterference, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "UDP/53 impairment vs TCP/53", "Нарушение UDP/53 относительно TCP/53"), boolSignal(ctx, state.DPI.L4UDPRestricted, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "HTTP/3 QUIC path impairment", "Нарушение пути HTTP/3 QUIC"), boolSignal(ctx, state.DPI.QUICRestricted, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "WireGuard handshake differential", "Дифференциальный WireGuard handshake"), boolSignal(ctx, state.DPI.WireGuardHandshakeImpairment, "OBSERVED (AMBIGUOUS)", "НАБЛЮДАЕТСЯ (НЕОДНОЗНАЧНО)", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "SNI-dependent TLS interference", "TLS-вмешательство, зависящее от SNI"), boolSignal(ctx, state.DPI.SNIBlocking, "OBSERVED", "НАБЛЮДАЕТСЯ", "NOT ESTABLISHED", "НЕ УСТАНОВЛЕНО"))
	fmt.Printf("  %-34s %s\n", i18n.T(ctx, "RST origin attribution", "Атрибуция источника RST"), styleOK.Render(i18n.T(ctx, "NOT PERFORMED", "НЕ ВЫПОЛНЯЛАСЬ")))

	if len(state.DPI.Evidence) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "EVIDENCE:", "СВИДЕТЕЛЬСТВА:")))
		for _, item := range state.DPI.Evidence {
			fmt.Println("  • " + item)
		}
	}
	if len(state.DPI.Warnings) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "MEASUREMENT LIMITATIONS:", "ОГРАНИЧЕНИЯ ИЗМЕРЕНИЯ:")))
		for _, item := range state.DPI.Warnings {
			fmt.Println("  • " + item)
		}
	}

	if state.DPI.PCAP != nil {
		pcap := state.DPI.PCAP
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "PACKET-LEVEL TCP RESET OBSERVATIONS:", "НАБЛЮДЕНИЯ TCP RESET НА УРОВНЕ ПАКЕТОВ:")))
		fmt.Printf("  Link type: %s (%d) | packets=%d | IPv4/TCP=%d | IPv4/UDP=%d | RST=%d | correlated RST=%d (exact=%d intent=%d) | correlated UDP=%d | TTL-anomalous RST=%d\n", pcap.LinkTypeName, pcap.LinkType, pcap.PacketsParsed, pcap.IPv4TCPPackets, pcap.IPv4UDPPackets, pcap.ResetCount, pcap.CorrelatedResets, pcap.ExactCorrelations, pcap.IntentCorrelations, pcap.CorrelatedUDP, pcap.TTLAnomalyCount)
		if state.DPI.RawResetObserved {
			fmt.Printf("  Configured TLS server port %d: %d observed source-port reset(s), origin unattributed.\n", state.DPI.RawResetServerPort, state.DPI.RawResetCount)
		}
		maxEvents := len(pcap.ResetEvents)
		if maxEvents > 20 {
			maxEvents = 20
		}
		for i, event := range pcap.ResetEvents[:maxEvents] {
			fmt.Printf("  RST #%d %s:%d -> %s:%d TTL=%d baseline=%d/%d delta=%d timing=%.3fms\n", i+1, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.TTL, event.BaselineTTL, event.BaselineSamples, event.TTLDelta, event.TriggerDelayMs)
			fmt.Printf("    SEQ/ACK: %s (plausible=%v) | attribution=%s\n", event.SequenceRelation, event.SequencePlausible, event.Attribution)
			if event.ProbeID != "" {
				fmt.Printf("    Probe correlation: %s kind=%s label=%q match=%s\n", event.ProbeID, event.ProbeKind, event.ProbeLabel, event.FlowMatch)
			}
		}
		if len(pcap.ResetEvents) > maxEvents {
			fmt.Printf("  ... %d additional RST event(s) omitted from CLI output; use --json or `netdoctor pcap FILE --json` for all events.\n", len(pcap.ResetEvents)-maxEvents)
		}
		if len(pcap.UDPEvidence) > 0 {
			fmt.Println(i18n.T(ctx, "  Correlated UDP probe events:", "  Сопоставленные события UDP-проб:"))
			maxUDP := len(pcap.UDPEvidence)
			if maxUDP > 20 {
				maxUDP = 20
			}
			for _, event := range pcap.UDPEvidence[:maxUDP] {
				fmt.Printf("    %s %s:%d -> %s:%d probe=%s kind=%s hint=%s\n", event.Direction, event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, event.ProbeID, event.ProbeKind, event.ProtocolHint)
			}
			if len(pcap.UDPEvidence) > maxUDP {
				fmt.Printf("    ... %d additional UDP event(s) omitted; use --json for all events.\n", len(pcap.UDPEvidence)-maxUDP)
			}
		}
		fmt.Println(i18n.T(ctx, "  Conclusion: ", "  Вывод: ") + localizePCAPNarrative(ctx, pcap.Conclusion))
	}

	if len(state.DPI.DNSIntegrity) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "DNS INTEGRITY: PLAINTEXT vs TWO DoH/HTTPS CONTROLS:", "ЦЕЛОСТНОСТЬ DNS: ОБЫЧНЫЙ DNS vs ДВА DoH/HTTPS-КОНТРОЛЯ:")))
		fmt.Printf("  %-18s %-14s %-18s %-22s %-22s %-10s %-8s %s\n", i18n.T(ctx, "DOMAIN", "ДОМЕН"), i18n.T(ctx, "FAMILY", "СЕМЕЙСТВО"), i18n.T(ctx, "PLAINTEXT A", "ОБЫЧНЫЙ A"), "CLOUDFLARE DOH", "GOOGLE DOH", i18n.T(ctx, "DIVERGENT", "РАСХОЖД."), "SINK", i18n.T(ctx, "GROUP", "ГРУППА"))
		fmt.Println("  " + strings.Repeat("─", 132))
		for _, probe := range state.DPI.DNSIntegrity {
			plain := strings.Join(probe.PlainIPs, ",")
			if plain == "" {
				plain = "ERR: " + probe.PlainError
			}
			controlText := []string{"-", "-"}
			for i, control := range probe.HTTPSControls {
				if i >= len(controlText) {
					break
				}
				controlText[i] = strings.Join(control.IPs, ",")
				if controlText[i] == "" {
					controlText[i] = "ERR: " + control.Error
				}
			}
			group := i18n.T(ctx, "control", "контроль")
			if probe.Suspected {
				group = i18n.T(ctx, "suspected", "подозреваемая")
			}
			fmt.Printf("  %-18s %-14s %-18s %-22s %-22s %-10v %-8v %s\n", probe.Domain, probe.Family, plain, controlText[0], controlText[1], probe.Divergent, probe.SinkMember, group)
		}
	}

	if len(state.DPI.DirectProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "DIRECT SERVICE PROBES:", "ПРЯМЫЕ ПРОБЫ СЕРВИСОВ:")))
		fmt.Printf("  %-18s %-16s %-18s %-7s %-5s %-5s %-12s %s\n", i18n.T(ctx, "DOMAIN", "ДОМЕН"), "IP", i18n.T(ctx, "STATUS", "СТАТУС"), "TCP", "TLS", "HTTP", i18n.T(ctx, "IP SOURCE", "ИСТОЧНИК IP"), i18n.T(ctx, "DETAIL", "ДЕТАЛИ"))
		fmt.Println("  " + strings.Repeat("─", 112))
		for _, p := range state.DPI.DirectProbes {
			status := styleOK.Render(p.Status)
			if p.Status != "OK" {
				status = styleWarn.Render(p.Status)
			}
			detail := i18n.T(ctx, "end-to-end probe completed", "end-to-end проба завершена")
			if p.Status != "OK" {
				detail = p.FailureInterpretation
			}
			if p.ResolutionError != "" {
				detail += i18n.T(ctx, "; DNS resolution error: ", "; ошибка DNS-разрешения: ") + p.ResolutionError
			}
			fmt.Printf("  %-18s %-16s %-18s %-7s %-5s %-5s %-12s %s\n", p.Domain, p.ResolvedIP, status, yesNo(ctx, p.TCPConnected), yesNo(ctx, p.TLSCompleted), yesNo(ctx, p.HTTPCompleted), p.ResolutionSource, detail)
		}
	}

	if len(state.DPI.QUICProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "HTTP/3 QUIC CONTROLS (same domain/IP vs HTTPS/TCP baseline):", "КОНТРОЛИ HTTP/3 QUIC (тот же domain/IP vs HTTPS/TCP baseline):")))
		fmt.Printf("  %-22s %-16s %-6s %-10s %-10s %-24s %s\n", i18n.T(ctx, "DOMAIN", "ДОМЕН"), "IP", i18n.T(ctx, "PORT", "ПОРТ"), "HTTPS/TCP", "HTTP/3", i18n.T(ctx, "STATUS", "СТАТУС"), i18n.T(ctx, "ERROR", "ОШИБКА"))
		fmt.Println("  " + strings.Repeat("─", 112))
		for _, probe := range state.DPI.QUICProbes {
			fmt.Printf("  %-22s %-16s %-6d %-10v %-10v %-24s %s\n", probe.Domain, probe.ResolvedIP, probe.Port, probe.TCPHTTPSOK, probe.HTTP3OK, probe.Status, probe.ErrorClass)
		}
	}

	if len(state.DPI.WireGuardProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "WIREGUARD AUTHENTICATED CONTROLS:", "АУТЕНТИФИЦИРОВАННЫЕ КОНТРОЛИ WIREGUARD:")))
		fmt.Printf("  %-18s %-24s %-12s %-12s %-24s %s\n", i18n.T(ctx, "NAME", "ИМЯ"), "ENDPOINT", "HTTPS BASE", "WG HANDSHAKE", i18n.T(ctx, "STATUS", "СТАТУС"), i18n.T(ctx, "NOTE", "ПРИМЕЧАНИЕ"))
		fmt.Println("  " + strings.Repeat("─", 116))
		for _, probe := range state.DPI.WireGuardProbes {
			note := probe.ErrorMsg
			if len(note) > 48 {
				note = note[:45] + "..."
			}
			fmt.Printf("  %-18s %-24s %-12v %-12v %-24s %s\n", probe.Name, probe.Endpoint, probe.BaselineOK, probe.HandshakeOK, probe.Status, note)
		}
		fmt.Println(i18n.T(ctx, "  Failed handshakes remain ambiguous without server-side responder health evidence.", "  Неуспешные handshake остаются неоднозначными без серверных данных о состоянии responder."))
	}

	if len(state.DPI.SNIResults) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "SAME-DESTINATION SNI MATRIX:", "SNI-МАТРИЦА НА ОДНОМ НАЗНАЧЕНИИ:")))
		fmt.Printf("  %-18s %-18s %-14s %-9s %s\n", i18n.T(ctx, "TARGET", "ЦЕЛЬ"), "SNI", i18n.T(ctx, "OUTCOME", "РЕЗУЛЬТАТ"), i18n.T(ctx, "ATTEMPTS", "ПОПЫТКИ"), i18n.T(ctx, "DETAIL", "ДЕТАЛИ"))
		fmt.Println("  " + strings.Repeat("─", 92))
		for _, p := range state.DPI.SNIResults {
			outcome := styleOK.Render("TLS OK")
			detail := i18n.T(ctx, "handshake completed", "handshake завершён")
			if !p.Success {
				outcome = styleWarn.Render(p.ErrorType)
				detail = p.ErrorMsg
				if p.ResetObserved {
					detail = i18n.T(ctx, "peer reset observed; reset origin is unknown", "наблюдался reset от peer; источник reset неизвестен")
				}
			}
			fmt.Printf("  %-18s %-18s %-14s %-9d %s\n", p.TargetName, p.SNI, outcome, p.Attempts, detail)
		}
	}

	if len(state.DPI.PortProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "L3/L4 CONTROL PROBES:", "КОНТРОЛЬНЫЕ ПРОБЫ L3/L4:")))
		fmt.Printf("  %-18s %-22s %-14s %s\n", i18n.T(ctx, "TARGET", "ЦЕЛЬ"), i18n.T(ctx, "PROTOCOL", "ПРОТОКОЛ"), i18n.T(ctx, "STATUS", "СТАТУС"), i18n.T(ctx, "DETAIL", "ДЕТАЛИ"))
		fmt.Println("  " + strings.Repeat("─", 82))
		for _, p := range state.DPI.PortProbes {
			status := styleOK.Render(p.Status)
			if p.Status != "OK" {
				status = styleWarn.Render(p.Status)
			}
			fmt.Printf("  %-18s %-22s %-14s %s\n", p.TargetName, p.Protocol, status, p.ErrorMsg)
		}
	}

	if len(state.DPI.EndpointTTLProbes) > 0 {
		fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "ENDPOINT TTL / APPROXIMATE HOP ESTIMATE:", "TTL ENDPOINT / ПРИБЛИЗИТЕЛЬНАЯ ОЦЕНКА HOP:")))
		fmt.Println(i18n.T(ctx, "  Initial TTL is inferred, not observed. These values do not locate a TSPU/middlebox.", "  Начальный TTL оценивается, а не наблюдается напрямую. Эти значения не определяют местоположение ТСПУ/middlebox."))
		for _, p := range state.DPI.EndpointTTLProbes {
			fmt.Printf(i18n.T(ctx, "  • %-16s reply TTL=%-3d approximate hops=%-2d — %s\n", "  • %-16s TTL ответа=%-3d примерно hop=%-2d — %s\n"), p.Target, p.ResponseTTL, p.EstimatedHops, p.Description)
		}
	}
}

func (r *CLIReporter) reportPlatformDetails(ctx context.Context, state *models.NetworkState) {
	fmt.Println("\n" + styleHeaderText.Render(i18n.T(ctx, "PLATFORM DETAILS", "СВЕДЕНИЯ О ПЛАТФОРМЕ")) + "\n")
	ifaces4, _ := state.Interfaces["parsed"].(map[string][]string)
	ifaces6, _ := state.Interfaces["parsed_ipv6"].(map[string][]string)
	links, _ := state.Interfaces["link_up"].(map[string]bool)
	names := make(map[string]bool)
	for name := range ifaces4 {
		names[name] = true
	}
	for name := range ifaces6 {
		names[name] = true
	}
	for name := range links {
		names[name] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		fmt.Printf("%-12s up=%v ipv4=%v ipv6=%v\n", name+":", links[name], ifaces4[name], ifaces6[name])
	}
	fmt.Printf("\n%-12s %v\n", "DNS:", state.DNS.Resolvers)
}

func (r *CLIReporter) reportExpertMode(ctx context.Context, state *models.NetworkState) {
	fmt.Println("\n" + styleHeaderText.Render(i18n.T(ctx, "=== EXPERT ANALYSIS MODE ===", "=== ЭКСПЕРТНЫЙ РЕЖИМ АНАЛИЗА ===")))
	fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "IP RULES:", "ПРАВИЛА IP:")))
	for _, rule := range state.Routing.Rules {
		fmt.Println("  • " + rule)
	}
	fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "KEY FIREWALL / INTERCEPTION RULES:", "КЛЮЧЕВЫЕ ПРАВИЛА FIREWALL / ПЕРЕХВАТА:")))
	for table, rules := range state.Firewall.TableRules {
		count := 0
		for _, rule := range rules {
			lower := strings.ToLower(rule)
			if strings.Contains(lower, "redirect") || strings.Contains(lower, "tproxy") || strings.Contains(lower, "mark") || strings.Contains(lower, "drop") || strings.Contains(lower, "reject") {
				if count == 0 {
					fmt.Printf("  [%s]\n", strings.ToUpper(table))
				}
				fmt.Println("    • " + rule)
				count++
				if count >= 15 {
					fmt.Println(i18n.T(ctx, "    … truncated", "    … обрезано"))
					break
				}
			}
		}
	}
	fmt.Println("\n" + styleSubHeader.Render(i18n.T(ctx, "PROXY / VPN CONTEXT:", "КОНТЕКСТ PROXY / VPN:")))
	fmt.Printf(i18n.T(ctx, "  Proxy process: %s | REDIRECT=%v | TPROXY=%v\n", "  Процесс прокси: %s | REDIRECT=%v | TPROXY=%v\n"), state.Proxy.SuspectedProxy, state.Proxy.HasRedirect, state.Proxy.HasTPROXY)
	fmt.Printf(i18n.T(ctx, "  VPN mode: %s | interfaces=%v\n", "  Режим VPN: %s | интерфейсы=%v\n"), state.VPN.Mode, state.VPN.Interfaces)
}

func localizePCAPNarrative(ctx context.Context, text string) string {
	if !i18n.IsRussian(ctx) {
		return text
	}
	switch text {
	case "Packet capture parsed. TCP resets, if present, remain unattributed; TTL or SEQ/ACK anomalies are supporting observations only and are not proof of middlebox injection.":
		return "Packet capture разобран. TCP reset, если они присутствуют, остаются неатрибутированными; аномалии TTL или SEQ/ACK являются лишь дополнительными наблюдениями и не доказывают инъекцию middlebox."
	default:
		return text
	}
}

func boolSignal(ctx context.Context, value bool, yesEN, yesRU, noEN, noRU string) string {
	if value {
		return styleWarn.Render(i18n.T(ctx, yesEN, yesRU))
	}
	return styleOK.Render(i18n.T(ctx, noEN, noRU))
}

func yesNo(ctx context.Context, value bool) string {
	if value {
		return i18n.T(ctx, "yes", "да")
	}
	return i18n.T(ctx, "no", "нет")
}
