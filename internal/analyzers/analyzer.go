package analyzers

import (
	"context"
	"strings"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
)

type DiagnosticAnalyzer struct {
	proxyDetector *detection.ProxyDetector
	vpnDetector   *detection.VPNDetector
}

func NewDiagnosticAnalyzer() *DiagnosticAnalyzer {
	return &DiagnosticAnalyzer{proxyDetector: detection.NewProxyDetector(), vpnDetector: detection.NewVPNDetector()}
}

func (a *DiagnosticAnalyzer) Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult {
	results := []models.CheckResult{}
	t := func(en, ru string) string { return i18n.T(ctx, en, ru) }
	tf := func(en, ru string, args ...any) string { return i18n.Tf(ctx, en, ru, args...) }
	state.Proxy = a.proxyDetector.Detect(state)
	state.VPN = a.vpnDetector.Detect(state)

	if state.Routing.PolicyRouting {
		results = append(results, models.CheckResult{ID: "POLICY_ROUTING_ACTIVE", Name: t("Policy Routing", "Маршрутизация по политикам"), Status: models.StatusWarn, Message: t("Advanced policy routing (ip rule) is active; direct-probe paths require extra care.", "Активна расширенная маршрутизация по политикам (ip rule); пути прямых проб требуют дополнительной проверки."), Severity: 1})
	}

	if state.System.ConntrackMax > 0 {
		usage := float64(state.System.ConntrackCount) / float64(state.System.ConntrackMax)
		if usage > 0.9 {
			results = append(results, models.CheckResult{ID: "CONNTRACK_EXHAUSTED", Name: t("System State", "Состояние системы"), Status: models.StatusError, Message: tf("Conntrack table near capacity (%.1f%% used).", "Таблица conntrack почти заполнена (использовано %.1f%%).", usage*100), Severity: 4})
		}
	}

	if state.Proxy.HasRedirect || state.Proxy.HasTPROXY {
		results = append(results, models.CheckResult{ID: "PROXY_INTERCEPTION", Name: t("Traffic Interception", "Перехват трафика"), Status: models.StatusWarn, Message: tf("Transparent redirection/TPROXY rules detected%s.", "Обнаружены правила прозрачного перенаправления/TPROXY%s.", proxySuffix(ctx, state.Proxy.SuspectedProxy)), Severity: 2})
	} else if state.Proxy.SuspectedProxy != "none" && state.Proxy.SuspectedProxy != "" {
		results = append(results, models.CheckResult{ID: "PROXY_PROCESS", Name: t("Proxy Process", "Процесс прокси"), Status: models.StatusWarn, Message: tf("Proxy process/listener detected: %s. This alone does not prove netdoctor traffic is intercepted.", "Обнаружен процесс/слушатель прокси: %s. Само по себе это не доказывает перехват трафика netdoctor.", state.Proxy.SuspectedProxy), Severity: 1})
	}

	if state.VPN.IsActive {
		info := []string{}
		if len(state.VPN.Interfaces) > 0 {
			info = append(info, t("interfaces: ", "интерфейсы: ")+strings.Join(state.VPN.Interfaces, ", "))
		}
		if len(state.VPN.Daemons) > 0 {
			info = append(info, t("daemons: ", "демоны: ")+strings.Join(state.VPN.Daemons, ", "))
		}
		results = append(results, models.CheckResult{ID: "VPN_STATUS", Name: t("VPN Status", "Статус VPN"), Status: models.StatusOK, Message: tf("VPN/TUN active [%s] (Mode: %s).", "VPN/TUN активен [%s] (режим: %s).", strings.Join(info, " | "), state.VPN.Mode), Details: map[string]interface{}{"mode": state.VPN.Mode}, Severity: 0})
	}

	if state.System.IPForward {
		results = append(results, models.CheckResult{Name: t("IP Forwarding", "IP-форвардинг"), Status: models.StatusWarn, Message: t("IP forwarding is enabled (net.ipv4.ip_forward=1).", "IP-форвардинг включён (net.ipv4.ip_forward=1)."), Severity: 1})
	}

	ifaces4, _ := state.Interfaces["parsed"].(map[string][]string)
	ifaces6, _ := state.Interfaces["parsed_ipv6"].(map[string][]string)
	linkUp, haveLinkState := state.Interfaces["link_up"].(map[string]bool)
	interfaceNames := make(map[string]bool)
	for name := range ifaces4 {
		interfaceNames[name] = true
	}
	for name := range ifaces6 {
		interfaceNames[name] = true
	}
	for name := range linkUp {
		interfaceNames[name] = true
	}

	hasUpIface := false
	for name := range interfaceNames {
		if name == "lo" {
			continue
		}
		v4, v6 := ifaces4[name], ifaces6[name]
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		up := true // compatibility fallback for synthetic states without link flags
		if haveLinkState {
			up = linkUp[name]
		}
		addrSummary := []string{}
		if len(v4) > 0 {
			addrSummary = append(addrSummary, "IPv4="+v4[0])
		}
		if len(v6) > 0 {
			addrSummary = append(addrSummary, "IPv6="+v6[0])
		}
		if !up {
			results = append(results, models.CheckResult{Name: t("Interface Stack", "Сетевые интерфейсы"), Status: models.StatusWarn, Message: tf("Interface %s has %s but link UP flag is not set.", "Интерфейс %s имеет %s, но флаг канала UP не установлен.", name, strings.Join(addrSummary, ", ")), Severity: 1})
			continue
		}
		hasUpIface = true
		results = append(results, models.CheckResult{Name: t("Interface Stack", "Сетевые интерфейсы"), Status: models.StatusOK, Message: tf("Interface %s is UP with %s", "Интерфейс %s поднят (UP), адреса: %s", name, strings.Join(addrSummary, ", ")), Severity: 0})
	}
	if !hasUpIface {
		results = append(results, models.CheckResult{Name: t("Interface Stack", "Сетевые интерфейсы"), Status: models.StatusError, Message: t("No UP non-loopback interface with IPv4 or IPv6 address was found.", "Не найден поднятый (UP) не-loopback интерфейс с адресом IPv4 или IPv6."), Severity: 3})
	}

	hasIPv4Default := false
	ipv4DefaultCount := 0
	ipv4Gateway := ""
	for _, raw := range state.Routes {
		route, _ := raw.(string)
		if !strings.HasPrefix(strings.TrimSpace(route), "default ") {
			continue
		}
		hasIPv4Default = true
		ipv4DefaultCount++
		fields := strings.Fields(route)
		for i, field := range fields {
			if field == "via" && i+1 < len(fields) {
				ipv4Gateway = fields[i+1]
			}
		}
	}

	hasIPv6Default := false
	ipv6DefaultCount := 0
	ipv6Gateway := ""
	for _, route := range strings.Split(state.Metadata["ip6_route"], "\n") {
		if !strings.HasPrefix(strings.TrimSpace(route), "default ") {
			continue
		}
		hasIPv6Default = true
		ipv6DefaultCount++
		fields := strings.Fields(route)
		for i, field := range fields {
			if field == "via" && i+1 < len(fields) {
				ipv6Gateway = fields[i+1]
			}
		}
	}

	if hasIPv4Default || hasIPv6Default {
		parts := []string{}
		if hasIPv4Default {
			msg := t("IPv4 default route", "маршрут IPv4 по умолчанию")
			if ipv4Gateway != "" {
				msg += t(" via ", " через ") + ipv4Gateway
			}
			parts = append(parts, msg)
		}
		if hasIPv6Default {
			msg := t("IPv6 default route", "маршрут IPv6 по умолчанию")
			if ipv6Gateway != "" {
				msg += t(" via ", " через ") + ipv6Gateway
			}
			parts = append(parts, msg)
		}
		results = append(results, models.CheckResult{Name: t("Routing Table", "Таблица маршрутизации"), Status: models.StatusOK, Message: strings.Join(parts, "; "), Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "NO_DEFAULT_ROUTE", Name: t("Routing Table", "Таблица маршрутизации"), Status: models.StatusError, Message: t("No IPv4 or IPv6 default route detected in the main routing tables.", "В основных таблицах маршрутизации не обнаружен маршрут по умолчанию IPv4 или IPv6."), Severity: 4})
	}
	if ipv4DefaultCount > 1 {
		results = append(results, models.CheckResult{ID: "MULTIPLE_DEFAULT_ROUTES", Name: t("Route Conflict", "Конфликт маршрутов"), Status: models.StatusWarn, Message: tf("Detected %d IPv4 main-table default routes; metrics/policy should be checked.", "Обнаружено %d маршрутов IPv4 по умолчанию в main; следует проверить метрики/политику.", ipv4DefaultCount), Severity: 1})
	}
	if ipv6DefaultCount > 1 {
		results = append(results, models.CheckResult{ID: "MULTIPLE_DEFAULT_ROUTES", Name: t("Route Conflict", "Конфликт маршрутов"), Status: models.StatusWarn, Message: tf("Detected %d IPv6 main-table default routes; metrics/policy should be checked.", "Обнаружено %d маршрутов IPv6 по умолчанию в main; следует проверить метрики/политику.", ipv6DefaultCount), Severity: 1})
	}

	if state.Connectivity.IsOnline {
		results = append(results, models.CheckResult{ID: "INTERNET_UP", Name: t("Host Internet Access", "Доступ хоста в Интернет"), Status: models.StatusOK, Message: t("Host-level internet connectivity was measured using the default system routing policy; this is separate from interface-bound censorship probes.", "Доступ хоста в Интернет измерен через системную политику маршрутизации по умолчанию; это отдельная проверка от проб, привязанных к интерфейсу."), Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "INTERNET_DOWN", Name: t("Host Internet Access", "Доступ хоста в Интернет"), Status: models.StatusError, Message: t("Host-level connectivity controls failed on the default system routing policy.", "Контрольные проверки доступности хоста не прошли через системную политику маршрутизации по умолчанию."), Details: state.Connectivity.Extra, Severity: 4})
	}

	if state.Firewall.HasOutputDrop {
		results = append(results, models.CheckResult{ID: "FIREWALL_OUTPUT_DROP", Name: t("Firewall", "Межсетевой экран"), Status: models.StatusWarn, Message: t("Local OUTPUT drop/reject rules were detected and may affect remote-probe interpretation.", "Обнаружены локальные правила OUTPUT drop/reject, которые могут влиять на интерпретацию удалённых проб."), Severity: 2})
	} else if state.Firewall.HasDropRules {
		results = append(results, models.CheckResult{Name: t("Firewall", "Межсетевой экран"), Status: models.StatusOK, Message: t("Local filtering rules exist, but no OUTPUT drop/reject rule was positively identified.", "Локальные правила фильтрации присутствуют, но правила OUTPUT drop/reject достоверно не обнаружены."), Severity: 0})
	}

	if len(state.DNS.Resolvers) == 0 {
		results = append(results, models.CheckResult{ID: "DNS_MISSING", Name: t("DNS Service", "Служба DNS"), Status: models.StatusError, Message: t("No nameserver entries were read from /etc/resolv.conf.", "В /etc/resolv.conf не найдено записей nameserver."), Severity: 4})
	} else if state.Connectivity.DNSWorks {
		results = append(results, models.CheckResult{ID: "DNS_STATUS", Name: t("DNS Service", "Служба DNS"), Status: models.StatusOK, Message: tf("Configured resolvers: %v; system DNS resolution succeeded.", "Настроенные резолверы: %v; системное DNS-разрешение успешно.", state.DNS.Resolvers), Severity: 0})
	} else {
		results = append(results, models.CheckResult{ID: "DNS_STATUS", Name: t("DNS Service", "Служба DNS"), Status: models.StatusError, Message: tf("Configured resolvers: %v, but a system DNS lookup failed.", "Настроенные резолверы: %v, но системный DNS-запрос завершился ошибкой.", state.DNS.Resolvers), Details: state.Connectivity.Extra, Severity: 3})
	}

	dpiSignal := false
	if state.DPI.DNSAnswerInterference {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_DNS_ANSWER_INTERFERENCE", Name: t("DNS Answer Interference", "Искажение ответов DNS"), Status: models.StatusError, Message: tf("Plaintext DNS for multiple suspected domains across independent service families converged to %s while two HTTPS DNS controls returned different A records. Scope=%s. Affected domains are excluded from L3/L7 inference.", "Обычный DNS для нескольких подозреваемых доменов из независимых семейств сервисов сошёлся к %s, тогда как два HTTPS DNS-контроля вернули другие A-записи. Область=%s. Эти домены исключены из выводов L3/L7.", state.DPI.DNSInterferenceIP, state.DPI.DNSInterferenceScope), Severity: 4})
	}
	if state.DPI.SelectiveIPFiltering {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_SELECTIVE_IP_FILTERING", Name: t("Selective IP Reachability", "Выборочная IP-доступность"), Status: models.StatusWarn, Message: t("Multiple suspected targets failed before TLS while multiple controls completed TCP/TLS. This is consistent with selective IP/prefix filtering, but does not locate the filter.", "Несколько подозреваемых целей не достигли TLS, тогда как несколько контрольных целей успешно завершили TCP/TLS. Это согласуется с выборочной фильтрацией IP/префиксов, но не определяет местоположение фильтра."), Severity: 3})
	}
	if state.DPI.ContextualTLSInterference {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_CONTEXTUAL_TLS", Name: t("Destination-Context TLS", "TLS в контексте назначения"), Status: models.StatusWarn, Message: t("Several suspected services repeatedly reach TCP but fail during TLS, while controls succeed and the same suspected SNIs complete TLS on alternate destination IPs. This is consistent with destination-context DPI/filtering or another destination-specific TLS-path issue, not a global SNI-only blacklist.", "Несколько подозреваемых сервисов стабильно устанавливают TCP, но завершаются ошибкой на TLS; контрольные цели успешны, а те же SNI проходят TLS на альтернативных IP. Это согласуется с фильтрацией, зависящей от назначения, или другой проблемой TLS-пути, но не с глобальным SNI-only blacklist."), Severity: 3})
	}
	if state.DPI.L4UDPRestricted {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_UDP53_IMPAIRMENT", Name: t("UDP/53 Differential", "Дифференциальный тест UDP/53"), Status: models.StatusWarn, Message: t("Protocol-valid DNS over UDP/53 failed on both controls while DNS over TCP/53 succeeded. This supports UDP/53-specific path impairment on the tested controls.", "Корректные DNS-запросы по UDP/53 завершились ошибкой на обоих контролях, тогда как DNS по TCP/53 успешен. Это указывает на нарушение пути UDP/53 для проверенных контролей."), Severity: 3})
	}
	if state.DPI.QUICRestricted {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_QUIC_IMPAIRMENT", Name: t("HTTP/3 QUIC Differential", "Дифференциальный тест HTTP/3 QUIC"), Status: models.StatusWarn, Message: t("Protocol-valid HTTP/3 over QUIC failed at transport level on at least two independent domain/IP controls while HTTPS/TCP to the same endpoints succeeded 3/3. This is consistent with UDP/443 QUIC-path impairment, not blanket UDP blocking.", "Корректный HTTP/3 поверх QUIC завершился транспортной ошибкой минимум на двух независимых domain/IP-контролях, тогда как HTTPS/TCP к тем же endpoint успешен 3/3. Это согласуется с нарушением QUIC-пути UDP/443, но не с блокировкой всего UDP."), Severity: 3})
	}
	if state.DPI.WireGuardHandshakeImpairment {
		results = append(results, models.CheckResult{ID: "WIREGUARD_HANDSHAKE_DIFFERENTIAL", Name: t("WireGuard Handshake Differential", "Дифференциальный тест WireGuard"), Status: models.StatusWarn, Message: t("Authenticated WireGuard handshakes received no response on at least two independent controls while same-IP HTTPS/TCP baselines succeeded. This may be path/protocol impairment, but responder failure or misconfiguration remains possible without server-side health evidence.", "Аутентифицированные WireGuard handshake не получили ответа минимум на двух независимых контролях при успешном HTTPS/TCP baseline на тех же IP. Возможна проблема пути/протокола, но без серверной телеметрии нельзя исключить отказ или неверную настройку responder."), Severity: 2})
	}
	if state.DPI.SNIBlocking {
		dpiSignal = true
		results = append(results, models.CheckResult{ID: "DPI_SNI_DIFFERENTIAL", Name: t("SNI-Dependent TLS", "TLS-зависимость от SNI"), Status: models.StatusError, Message: t("Same-destination control SNIs succeeded while multiple suspected SNIs repeatedly reset/timed out on at least two targets. This is strong evidence of SNI-dependent TLS interference.", "Контрольные SNI на тех же назначениях успешны, тогда как несколько подозреваемых SNI стабильно получают reset/timeout минимум на двух целях. Это сильное свидетельство TLS-вмешательства, зависящего от SNI."), Severity: 3})
	}
	if state.DPI.InconsistentSNI {
		results = append(results, models.CheckResult{ID: "DPI_SNI_INCONSISTENT", Name: t("SNI Inconsistency", "Непоследовательность SNI"), Status: models.StatusWarn, Message: t("The same SNI produced different outcomes across destination IPs; destination context matters and a global SNI-only blacklist is not an adequate model.", "Один и тот же SNI дал разные результаты на разных IP назначения; контекст назначения важен, поэтому модель глобального SNI-only blacklist недостаточна."), Severity: 2})
	}
	if state.DPI.RawResetObserved {
		results = append(results, models.CheckResult{ID: "RAW_TCP_RESET", Name: t("TCP Reset Observation", "Наблюдение TCP RST"), Status: models.StatusWarn, Message: t("One or more server-side TLS-port TCP resets were observed in packet capture. They are TLS-path observations; reset origin is not attributed.", "В packet capture наблюдались один или несколько TCP RST со стороны TLS-порта сервера. Это наблюдение TLS-пути; источник reset не атрибутируется."), Severity: 1})
	}
	if !dpiSignal && !state.DPI.WireGuardHandshakeImpairment {
		results = append(results, models.CheckResult{Name: t("DPI Restrictions", "Ограничения DPI"), Status: models.StatusOK, Message: t("No censorship mechanism was proven by the current differential tests. Raw endpoint failures may still be present.", "Текущие дифференциальные тесты не доказали ни один механизм цензуры. Отдельные ошибки endpoint всё ещё могут присутствовать."), Severity: 0})
	}

	return results
}

func proxySuffix(ctx context.Context, name string) string {
	if name == "" || name == "none" {
		return ""
	}
	return i18n.T(ctx, " (process: ", " (процесс: ") + name + ")"
}
