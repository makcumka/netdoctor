package engines

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

type Rule struct {
	ID             string
	Name           string
	Condition      func([]models.CheckResult) (bool, []string)
	RootCause      string
	Weight         float64
	FixSuggestions []string
	FixAction      string
	FixArgs        []string
}

type DiagnosticEngine struct{ Rules []Rule }

func NewDiagnosticEngine() *DiagnosticEngine {
	return &DiagnosticEngine{Rules: []Rule{
		{
			ID: "DPI_MULTIPLE_SIGNALS", Name: "Multiple Distinct Filtering Signals", Weight: 20,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				ids := map[string]bool{"DPI_DNS_ANSWER_INTERFERENCE": true, "DPI_SELECTIVE_IP_FILTERING": true, "DPI_CONTEXTUAL_TLS": true, "DPI_UDP53_IMPAIRMENT": true, "DPI_QUIC_IMPAIRMENT": true, "DPI_SNI_DIFFERENTIAL": true}
				var evidence []string
				for _, r := range curr {
					if ids[r.ID] {
						evidence = append(evidence, r.Message)
					}
				}
				return len(evidence) >= 2, evidence
			},
			RootCause:      "Multiple distinct protocol/control families indicate network-path interference. The measurements do not by themselves identify a specific TSPU device or physical filter location.",
			FixSuggestions: []string{"Repeat the measurement with local transparent proxies disabled", "Compare against a second network or controlled VPN path", "Capture packets when attribution of resets/drop location is required"},
		},

		{
			ID: "DPI_DNS_INTERFERENCE", Name: "Plaintext DNS Answer Interference", Weight: 21,
			Condition:      hasCheck("DPI_DNS_ANSWER_INTERFERENCE"),
			RootCause:      "Multiple unrelated suspected domains converge to the same plaintext-DNS address on the tested path while two independent HTTPS DNS controls return different A records. This is strong differential evidence that plaintext DNS answers are being altered or redirected somewhere on the tested path; ordinary per-resolver CDN variation is not sufficient to trigger this rule.",
			FixSuggestions: []string{"Compare with a second DoH provider/network path", "Use DoH/DoT for name resolution", "Repeat with local transparent proxy rules disabled before attributing the interference to the ISP"},
		},
		{
			ID: "DPI_SELECTIVE_IP", Name: "Selective IP/Prefix Reachability Interference", Weight: 18,
			Condition:      hasCheck("DPI_SELECTIVE_IP_FILTERING"),
			RootCause:      "Several suspected targets fail before TLS while multiple controls remain reachable. This is consistent with selective IP/prefix filtering, routing blackholes, or another destination-specific network-path issue.",
			FixSuggestions: []string{"Repeat against multiple resolved IPs per service", "Compare traceroute/TCP behavior from another network", "Exclude local firewall/TUN policy before attributing the failure to the ISP"},
		},
		{
			ID: "DPI_CONTEXTUAL_TLS", Name: "Destination-Context TLS Interference", Weight: 18.5,
			Condition:      hasCheck("DPI_CONTEXTUAL_TLS"),
			RootCause:      "Multiple suspected services establish TCP but repeatedly fail at TLS, while direct controls succeed and the same suspected SNIs succeed against alternate destination IPs. This points to destination-context filtering/interference rather than a global SNI-only rule.",
			FixSuggestions: []string{"Repeat against multiple IPs for each affected service", "Compare the same matrix over another ISP/VPN path", "Use packet capture to distinguish silent drop from endpoint-side TLS behavior"},
		},
		{
			ID: "DPI_SNI", Name: "SNI-Dependent TLS Interference", Weight: 19,
			Condition:      hasCheck("DPI_SNI_DIFFERENTIAL"),
			RootCause:      "Comparative same-destination TLS probes show a reproducible dependency on ClientHello SNI. This is strong evidence of SNI-aware interference, without proving which device generated it.",
			FixSuggestions: []string{"Repeat with packet capture to distinguish reset from silent drop", "Test ECH where supported", "Compare the same SNI matrix over an independent network path"},
		},
		{
			ID: "DPI_UDP53", Name: "UDP/53 Impairment", Weight: 17,
			Condition:      hasCheck("DPI_UDP53_IMPAIRMENT"),
			RootCause:      "Protocol-valid DNS controls succeed over TCP/53 but fail over UDP/53, supporting UDP/53-specific impairment on the tested path.",
			FixSuggestions: []string{"Confirm with a second resolver and network", "Use TCP/DoT/DoH when UDP DNS is unavailable", "Do not generalize this result to QUIC or WireGuard without protocol-valid controls"},
		},
		{
			ID: "DPI_QUIC", Name: "HTTP/3 QUIC Path Impairment", Weight: 17.5,
			Condition:      hasCheck("DPI_QUIC_IMPAIRMENT"),
			RootCause:      "Protocol-valid HTTP/3 controls fail at QUIC transport on independent domain/IP endpoints while HTTPS/TCP to the same endpoints succeeds repeatedly. This is consistent with UDP/443 QUIC-path impairment, without proving which device or policy causes it.",
			FixSuggestions: []string{"Repeat over a second network path", "Compare with local transparent proxy disabled", "Inspect packet capture for outbound QUIC and ICMP/UDP errors", "Do not generalize the result to all UDP protocols"},
		},
		{
			ID: "WIREGUARD_HANDSHAKE_DIFFERENTIAL", Name: "WireGuard Handshake Differential", Weight: 15.5,
			Condition:      hasCheck("WIREGUARD_HANDSHAKE_DIFFERENTIAL"),
			RootCause:      "Authenticated WireGuard handshakes fail on independent controls while same-IP HTTPS/TCP baselines remain healthy. This can be caused by WireGuard-specific path interference, but responder outage or peer misconfiguration cannot be excluded without server-side health evidence.",
			FixSuggestions: []string{"Verify both diagnostic responders from server-side telemetry", "Confirm the client public key is configured on every responder", "Repeat over another network path", "Do not label this as censorship without responder-health evidence"},
		},
		{
			ID: "TRANSPARENT_PROXY", Name: "Local Transparent Proxy Present", Weight: 12,
			Condition:      hasCheck("PROXY_INTERCEPTION"),
			RootCause:      "Local REDIRECT/TPROXY rules are active and can alter the path or outcome of censorship probes.",
			FixSuggestions: []string{"Inspect nftables/iptables policy routing", "Repeat direct-path tests with the proxy disabled", "Verify interface binding and mark exemptions"},
		},
		{
			ID: "CONNTRACK_EXHAUSTED", Name: "Conntrack Capacity Exhausted", Weight: 14,
			Condition:      hasCheck("CONNTRACK_EXHAUSTED"),
			RootCause:      "The kernel conntrack table is near capacity and can prevent new connections.",
			FixSuggestions: []string{"Investigate connection load before increasing limits", "Inspect nf_conntrack_count and active flows"},
		},
		{
			ID: "FIREWALL_OUTPUT", Name: "Local OUTPUT Filtering", Weight: 13,
			Condition:      hasCheck("FIREWALL_OUTPUT_DROP"),
			RootCause:      "Local OUTPUT drop/reject rules may explain remote probe failures.",
			FixSuggestions: []string{"Inspect rule counters before changing firewall policy", "Temporarily isolate the relevant rule in a controlled test"},
		},
		{
			ID: "VPN_DEFAULT_ROUTE_BROKEN", Name: "VPN Default Route Broken", Weight: 14,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				var vpn, down bool
				var evidence []string
				for _, r := range curr {
					if r.ID == "VPN_STATUS" && fmt.Sprint(r.Details["mode"]) == "Full" {
						vpn = true
						evidence = append(evidence, r.Message)
					}
					if r.ID == "INTERNET_DOWN" {
						down = true
						evidence = append(evidence, r.Message)
					}
				}
				return vpn && down, evidence
			},
			RootCause:      "A full-tunnel VPN route is active while connectivity controls fail.",
			FixSuggestions: []string{"Verify VPN peer reachability", "Inspect route and firewall policy", "Test without the VPN"},
		},
		{
			ID: "DNS_FAILURE", Name: "DNS Failure", Weight: 10,
			Condition: func(curr []models.CheckResult) (bool, []string) {
				var evidence []string
				for _, r := range curr {
					if (r.ID == "DNS_STATUS" || r.ID == "DNS_MISSING") && r.Status == models.StatusError {
						evidence = append(evidence, r.Message)
					}
				}
				return len(evidence) > 0, evidence
			},
			RootCause:      "Configured DNS resolution failed during the measurement.",
			FixSuggestions: []string{"Inspect /etc/resolv.conf and systemd-resolved", "Test the configured resolver directly"},
		},
		{
			ID: "NO_DEFAULT_ROUTE", Name: "No Default Route", Weight: 11,
			Condition: hasCheck("NO_DEFAULT_ROUTE"), RootCause: "The main routing table has no default route.",
			FixSuggestions: []string{"Verify DHCP/network-manager state", "Inspect policy-routing tables before adding a route"},
		},
	}}
}

func hasCheck(id string) func([]models.CheckResult) (bool, []string) {
	return func(curr []models.CheckResult) (bool, []string) {
		for _, r := range curr {
			if r.ID == id {
				return true, []string{r.Message}
			}
		}
		return false, nil
	}
}

func (e *DiagnosticEngine) Diagnose(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	var matched []models.Cause
	for _, rule := range e.Rules {
		if ok, evidence := rule.Condition(results); ok {
			rule = localizeRule(ctx, rule)
			score := rule.Weight + float64(len(evidence))*1.5
			matched = append(matched, models.Cause{ID: rule.ID, Title: rule.Name, RootCause: rule.RootCause, Evidence: evidence, FixSuggestions: rule.FixSuggestions, FixAction: rule.FixAction, FixArgs: rule.FixArgs, Score: score})
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Score > matched[j].Score })
	if len(matched) == 0 {
		return models.Diagnosis{PrimaryCause: models.Cause{Title: i18n.T(ctx, "No Known Root Cause Matched", "Известная первопричина не определена"), RootCause: i18n.T(ctx, "The current rule set found no sufficiently supported issue pattern.", "Текущий набор правил не нашёл достаточно подтверждённого шаблона проблемы."), FixSuggestions: []string{i18n.T(ctx, "Inspect raw observations if symptoms persist.", "Если симптомы сохраняются, проверьте исходные наблюдения.")}}, EvidenceScore: 0, Explanation: i18n.T(ctx, "No diagnostic rule matched. This is not proof that the network is healthy.", "Ни одно диагностическое правило не сработало. Это не является доказательством исправности сети.")}
	}
	primary := matched[0]
	var secondary []models.Cause
	if len(matched) > 1 {
		secondary = matched[1:]
	}
	evidenceText := strings.TrimSpace(strings.Join(primary.Evidence, "; "))
	evidenceText = strings.TrimRight(evidenceText, ".")
	return models.Diagnosis{
		PrimaryCause: primary, SecondaryCauses: secondary, EvidenceScore: primary.Score,
		Explanation: i18n.Tf(ctx, "Top rule-ranked hypothesis is '%s' (rule-rank score %.1f): %s.", "Гипотеза с наивысшим рейтингом правил — '%s' (рейтинг %.1f): %s.", primary.Title, primary.Score, evidenceText),
	}
}

func localizeRule(ctx context.Context, rule Rule) Rule {
	if !i18n.IsRussian(ctx) {
		return rule
	}
	type translated struct {
		name, root string
		fixes      []string
	}
	translations := map[string]translated{
		"DPI_MULTIPLE_SIGNALS":             {"Несколько независимых сигналов фильтрации", "Несколько независимых семейств протоколов/контролей указывают на вмешательство в сетевой путь. Эти измерения сами по себе не определяют конкретное устройство ТСПУ или физическое местоположение фильтра.", []string{"Повторить измерение с отключёнными локальными прозрачными прокси", "Сравнить со второй сетью или контролируемым VPN-путём", "Использовать packet capture, если требуется атрибуция reset/drop"}},
		"DPI_DNS_INTERFERENCE":             {"Искажение ответов обычного DNS", "Несколько несвязанных подозреваемых доменов сходятся к одному адресу обычного DNS на проверяемом пути, тогда как два независимых HTTPS DNS-контроля возвращают другие A-записи. Это сильное дифференциальное свидетельство изменения или перенаправления DNS-ответов где-то на проверяемом пути; обычной CDN-разницы между резолверами недостаточно для срабатывания правила.", []string{"Сравнить со вторым DoH-провайдером или другой сетью", "Использовать DoH/DoT для разрешения имён", "Повторить с отключёнными локальными правилами прозрачного прокси перед атрибуцией провайдеру"}},
		"DPI_SELECTIVE_IP":                 {"Выборочное вмешательство в доступность IP/префиксов", "Несколько подозреваемых целей завершаются ошибкой до TLS, тогда как несколько контролей доступны. Это согласуется с выборочной фильтрацией IP/префиксов, routing blackhole или другой проблемой сетевого пути, зависящей от назначения.", []string{"Повторить для нескольких IP каждого сервиса", "Сравнить traceroute/TCP из другой сети", "Исключить локальный firewall/TUN policy перед атрибуцией провайдеру"}},
		"DPI_CONTEXTUAL_TLS":               {"TLS-вмешательство в контексте назначения", "Несколько подозреваемых сервисов устанавливают TCP, но стабильно завершаются ошибкой на TLS; прямые контроли успешны, а те же подозреваемые SNI проходят TLS на альтернативных IP. Это указывает на вмешательство, зависящее от назначения, а не на глобальное SNI-only правило.", []string{"Повторить для нескольких IP каждого затронутого сервиса", "Сравнить ту же матрицу через другого провайдера/VPN", "Использовать packet capture для различения silent drop и TLS-поведения endpoint"}},
		"DPI_SNI":                          {"TLS-вмешательство, зависящее от SNI", "Сравнительные TLS-пробы на одном назначении показывают воспроизводимую зависимость от SNI в ClientHello. Это сильное свидетельство SNI-aware вмешательства без доказательства того, какое устройство его создаёт.", []string{"Повторить с packet capture для различения reset и silent drop", "Проверить ECH там, где он поддерживается", "Сравнить ту же SNI-матрицу через независимый сетевой путь"}},
		"DPI_UDP53":                        {"Нарушение UDP/53", "Корректные DNS-контроли проходят по TCP/53, но не проходят по UDP/53, что подтверждает специфическое нарушение UDP/53 на проверяемом пути.", []string{"Подтвердить вторым резолвером и другой сетью", "Использовать TCP/DoT/DoH, когда UDP DNS недоступен", "Не переносить этот результат на QUIC или WireGuard без корректных протокольных контролей"}},
		"DPI_QUIC":                         {"Нарушение пути HTTP/3 QUIC", "Корректные HTTP/3-контроли завершаются транспортной ошибкой QUIC на независимых domain/IP endpoint, тогда как HTTPS/TCP к тем же endpoint стабильно успешен. Это согласуется с нарушением QUIC-пути UDP/443 без доказательства конкретного устройства или политики.", []string{"Повторить через второй сетевой путь", "Сравнить с отключённым локальным прозрачным прокси", "Проверить packet capture на исходящий QUIC и ICMP/UDP ошибки", "Не переносить результат на все UDP-протоколы"}},
		"WIREGUARD_HANDSHAKE_DIFFERENTIAL": {"Дифференциальный тест WireGuard handshake", "Аутентифицированные WireGuard handshake не проходят на независимых контролях при здоровом HTTPS/TCP baseline на тех же IP. Причиной может быть специфическое вмешательство в WireGuard-путь, но без серверной телеметрии нельзя исключить недоступность responder или ошибку конфигурации peer.", []string{"Проверить оба диагностических responder по серверной телеметрии", "Убедиться, что публичный ключ клиента настроен на каждом responder", "Повторить через другой сетевой путь", "Не обозначать результат как цензуру без подтверждения здоровья responder"}},
		"TRANSPARENT_PROXY":                {"Обнаружен локальный прозрачный прокси", "Активны локальные правила REDIRECT/TPROXY, которые могут менять путь или результат цензурных проб.", []string{"Проверить nftables/iptables и policy routing", "Повторить прямые тесты с отключённым прокси", "Проверить привязку интерфейса и исключения mark"}},
		"CONNTRACK_EXHAUSTED":              {"Исчерпание таблицы conntrack", "Таблица conntrack ядра почти заполнена и может мешать созданию новых соединений.", []string{"Исследовать нагрузку соединений до увеличения лимитов", "Проверить nf_conntrack_count и активные потоки"}},
		"FIREWALL_OUTPUT":                  {"Локальная фильтрация OUTPUT", "Локальные правила OUTPUT drop/reject могут объяснять ошибки удалённых проб.", []string{"Проверить счётчики правил перед изменением firewall policy", "Временно изолировать соответствующее правило в контролируемом тесте"}},
		"VPN_DEFAULT_ROUTE_BROKEN":         {"Нарушен маршрут по умолчанию через VPN", "Активен full-tunnel VPN-маршрут, при этом контрольные проверки доступности завершаются ошибкой.", []string{"Проверить доступность VPN peer", "Проверить маршруты и firewall policy", "Проверить без VPN"}},
		"DNS_FAILURE":                      {"Ошибка DNS", "Настроенное DNS-разрешение завершилось ошибкой во время измерения.", []string{"Проверить /etc/resolv.conf и systemd-resolved", "Проверить настроенный резолвер напрямую"}},
		"NO_DEFAULT_ROUTE":                 {"Нет маршрута по умолчанию", "В основной таблице маршрутизации отсутствует маршрут по умолчанию.", []string{"Проверить состояние DHCP/network-manager", "Проверить таблицы policy routing перед добавлением маршрута"}},
	}
	if tr, ok := translations[rule.ID]; ok {
		rule.Name, rule.RootCause, rule.FixSuggestions = tr.name, tr.root, tr.fixes
	}
	return rule
}

func (e *DiagnosticEngine) Run(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	return e.Diagnose(ctx, results)
}
