package collectors

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/maxim/netdoctor/internal/detection"
	"github.com/maxim/netdoctor/internal/i18n"
	"github.com/maxim/netdoctor/pkg/models"
	"golang.org/x/sys/unix"
)

type SelfTestOptions struct {
	Interface               string
	ProbeManifest           string
	SocketMark              string
	WireGuardPrivateKeyFile string
}

type SelfTestCheck struct {
	Name    string        `json:"name"`
	Status  models.Status `json:"status"`
	Message string        `json:"message"`
}

type SelfTestReport struct {
	Ready  bool            `json:"ready"`
	Checks []SelfTestCheck `json:"checks"`
}

// RunSelfTest validates measurement prerequisites without running the censorship
// inference suite. A WARN means the measurement can still run with a limitation;
// ERROR means a requested prerequisite is unusable or misconfigured.
func RunSelfTest(ctx context.Context, opts SelfTestOptions) SelfTestReport {
	report := SelfTestReport{Ready: true}
	t := func(en, ru string) string { return i18n.T(ctx, en, ru) }
	tf := func(en, ru string, args ...any) string { return i18n.Tf(ctx, en, ru, args...) }
	add := func(name string, status models.Status, message string) {
		name = localizeSelfTestName(ctx, name)
		report.Checks = append(report.Checks, SelfTestCheck{Name: name, Status: status, Message: message})
		if status == models.StatusError {
			report.Ready = false
		}
	}

	iface, ifaceErr := selfTestInterface(opts.Interface)
	if ifaceErr != nil {
		add("Interface", models.StatusError, ifaceErr.Error())
	} else if iface == nil {
		add("Interface", models.StatusWarn, t("No explicit interface requested; active probes will follow host routing policy.", "Явный интерфейс не указан; активные пробы будут следовать системной политике маршрутизации."))
	} else {
		addrs, err := iface.Addrs()
		if err != nil {
			add("Interface", models.StatusError, tf("read addresses for %s: %v", "не удалось прочитать адреса интерфейса %s: %v", iface.Name, err))
		} else {
			has4, has6 := false, false
			for _, addr := range addrs {
				ip, _, err := net.ParseCIDR(addr.String())
				if err != nil {
					continue
				}
				if ip.To4() != nil {
					has4 = true
				} else {
					has6 = true
				}
			}
			msg := tf("Interface %s exists; IPv4=%v IPv6=%v flags=%s.", "Интерфейс %s существует; IPv4=%v IPv6=%v флаги=%s.", iface.Name, has4, has6, iface.Flags.String())
			if !has4 {
				add("Interface", models.StatusWarn, msg+t(" The current active censorship probe manifest is IPv4-only, so DPI probes will be skipped on this interface.", " Текущий манифест активных проб цензуры поддерживает только IPv4, поэтому DPI-пробы на этом интерфейсе будут пропущены."))
			} else {
				add("Interface", models.StatusOK, msg)
			}
		}
	}

	detector, err := selfTestDetector(opts.ProbeManifest)
	if err != nil {
		add("Probe Manifest", models.StatusError, err.Error())
	} else {
		source := t("built-in defaults", "встроенные значения по умолчанию")
		if opts.ProbeManifest != "" {
			source = opts.ProbeManifest
		}
		add("Probe Manifest", models.StatusOK, tf("%s loaded: direct=%d SNI-targets=%d DNS-controls=%d QUIC-controls=%d WireGuard-controls=%d.", "%s загружен: direct=%d SNI-targets=%d DNS-controls=%d QUIC-controls=%d WireGuard-controls=%d.", source, len(detector.DirectTargets), len(detector.SNITargets), len(detector.DNSControls), len(detector.QUICControls), len(detector.WireGuardControls)))
	}

	mark, markErr := parseSelfTestMark(opts.SocketMark)
	if markErr != nil {
		add("Socket Mark", models.StatusError, markErr.Error())
	}

	state := &models.NetworkState{Firewall: models.FirewallState{TableRules: make(map[string][]string), Extra: make(map[string]interface{})}}
	if output, err := exec.CommandContext(ctx, "ip", "rule", "show").Output(); err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			if strings.TrimSpace(line) != "" {
				state.Routing.Rules = append(state.Routing.Rules, line)
			}
		}
		state.Routing.PolicyRouting = hasNonDefaultIPRule(state.Routing.Rules)
	} else {
		add("Local Path Context", models.StatusWarn, tf("could not read ip rule state: %v", "не удалось прочитать состояние ip rule: %v", err))
	}
	collector := NewLinuxCollector()
	collector.collectAdvancedIptables(ctx, state)
	collector.collectAdvancedNftables(ctx, state)
	if state.Routing.PolicyRouting || state.Proxy.HasRedirect || state.Proxy.HasTPROXY {
		parts := []string{}
		if state.Routing.PolicyRouting {
			parts = append(parts, "policy routing")
		}
		if state.Proxy.HasRedirect {
			parts = append(parts, "REDIRECT")
		}
		if state.Proxy.HasTPROXY {
			parts = append(parts, "TPROXY")
		}
		add("Local Path Context", models.StatusWarn, t("Detected ", "Обнаружено: ")+strings.Join(parts, ", ")+t(". Interface binding does not prove that local interception is bypassed; ISP/TSPU attribution remains limited.", ". Привязка к интерфейсу не доказывает обход локального перехвата; атрибуция провайдеру/ТСПУ остаётся ограниченной."))
	} else {
		add("Local Path Context", models.StatusOK, t("No custom policy-routing or transparent REDIRECT/TPROXY state was observed by the available checks.", "Доступные проверки не обнаружили пользовательскую policy routing или прозрачные REDIRECT/TPROXY."))
	}

	if ifaceErr == nil && markErr == nil {
		dialer, note := getBypassDialerWithContext(ctx, state, opts.Interface, mark)
		lc := net.ListenConfig{Control: dialer.Control}
		pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if err != nil {
			add("Socket Binding", models.StatusError, tf("cannot create diagnostic UDP socket with requested interface/mark policy: %v", "не удалось создать диагностический UDP-сокет с заданной политикой interface/mark: %v", err))
		} else {
			_ = pc.Close()
			add("Socket Binding", models.StatusOK, note)
		}
		if opts.SocketMark != "" && err == nil {
			add("Socket Mark", models.StatusOK, tf("SO_MARK %s was accepted on a diagnostic UDP socket.", "SO_MARK %s принят диагностическим UDP-сокетом.", opts.SocketMark))
		} else if opts.SocketMark == "" {
			add("Socket Mark", models.StatusOK, t("No explicit SO_MARK requested; netdoctor will not guess or auto-apply a routing mark.", "Явный SO_MARK не запрошен; netdoctor не будет угадывать или автоматически применять routing mark."))
		}

		dns := NewLinuxCollector().parseResolvConf("/etc/resolv.conf")
		resolver, source, note := buildBoundResolverWithContext(ctx, dialer, dns.Resolvers, opts.Interface)
		dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := resolver.LookupIP(dnsCtx, "ip4", "example.com")
		cancel()
		if err != nil || len(ips) == 0 {
			add("Resolver Path", models.StatusError, tf("%s resolver check failed: %v. %s", "проверка резолвера %s завершилась ошибкой: %v. %s", source, err, note))
		} else {
			add("Resolver Path", models.StatusOK, tf("%s resolved example.com via the selected socket policy. %s", "%s разрешил example.com через выбранную socket policy. %s", source, note))
		}
	}

	if iface != nil {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons16(unix.ETH_P_ALL)))
		if err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				add("AF_PACKET", models.StatusWarn, t("Raw packet capture is unavailable to this process (CAP_NET_RAW/root missing). Diagnose can still run, but --pcap-out and interface_observed path evidence will be unavailable.", "Raw packet capture недоступен этому процессу (нет CAP_NET_RAW/root). Diagnose может работать, но --pcap-out и подтверждение пути interface_observed будут недоступны."))
			} else {
				add("AF_PACKET", models.StatusWarn, tf("raw capture capability check failed: %v", "проверка возможности raw capture завершилась ошибкой: %v", err))
			}
		} else {
			bindErr := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons16(unix.ETH_P_ALL), Ifindex: iface.Index})
			_ = unix.Close(fd)
			if bindErr != nil {
				add("AF_PACKET", models.StatusWarn, tf("raw socket opened but could not bind to %s: %v", "raw-сокет открыт, но не удалось привязать его к %s: %v", iface.Name, bindErr))
			} else {
				add("AF_PACKET", models.StatusOK, tf("raw capture socket can bind to %s; --pcap-out is available.", "raw capture socket может привязаться к %s; --pcap-out доступен.", iface.Name))
			}
		}
	} else {
		add("AF_PACKET", models.StatusWarn, t("Capture capability was not tested because no explicit interface was supplied.", "Возможность capture не проверялась, поскольку явный интерфейс не указан."))
	}

	if detector != nil {
		if len(detector.QUICControls) >= 2 {
			add("HTTP/3 Controls", models.StatusOK, tf("%d protocol-valid QUIC controls are configured; diagnose will verify HTTPS/TCP baselines and HTTP/3 outcomes.", "Настроено %d корректных QUIC-контроля; diagnose проверит HTTPS/TCP baseline и результаты HTTP/3.", len(detector.QUICControls)))
		} else {
			add("HTTP/3 Controls", models.StatusWarn, t("Fewer than two QUIC controls are configured; strong QUIC-path inference is disabled.", "Настроено менее двух QUIC-контролей; сильный вывод о QUIC-пути отключён."))
		}

		if len(detector.WireGuardControls) == 0 {
			add("WireGuard Controls", models.StatusWarn, t("No authenticated WireGuard responder controls are configured; WireGuard censorship will not be inferred.", "Аутентифицированные WireGuard responder-контроли не настроены; вывод о цензуре WireGuard выполняться не будет."))
		} else if opts.WireGuardPrivateKeyFile == "" {
			add("WireGuard Controls", models.StatusError, t("WireGuard controls are present in the manifest but --wireguard-private-key-file was not supplied.", "В манифесте есть WireGuard-контроли, но --wireguard-private-key-file не указан."))
		} else if err := validateSelfTestWireGuardKey(opts.WireGuardPrivateKeyFile); err != nil {
			add("WireGuard Controls", models.StatusError, err.Error())
		} else {
			add("WireGuard Controls", models.StatusOK, tf("%d authenticated responders are configured and the diagnostic private-key file is valid and private.", "Настроено %d аутентифицированных responder; диагностический файл приватного ключа корректен и защищён.", len(detector.WireGuardControls)))
		}
	}

	return report
}

func localizeSelfTestName(ctx context.Context, name string) string {
	if !i18n.IsRussian(ctx) {
		return name
	}
	switch name {
	case "Interface":
		return "Интерфейс"
	case "Probe Manifest":
		return "Манифест проб"
	case "Socket Mark":
		return "Метка сокета"
	case "Local Path Context":
		return "Контекст локального пути"
	case "Socket Binding":
		return "Привязка сокета"
	case "Resolver Path":
		return "Путь резолвера"
	case "HTTP/3 Controls":
		return "Контроли HTTP/3"
	case "WireGuard Controls":
		return "Контроли WireGuard"
	default:
		return name
	}
}

func selfTestInterface(name string) (*net.Interface, error) {
	if name == "" {
		return nil, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("invalid interface %q: %w", name, err)
	}
	return iface, nil
}

func selfTestDetector(path string) (*detection.DPIDetector, error) {
	if path == "" {
		return detection.NewDPIDetector(), nil
	}
	return detection.LoadDPIDetector(path)
}

func parseSelfTestMark(raw string) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := strconv.ParseUint(raw, 0, 32)
	if err != nil || value == 0 {
		return nil, fmt.Errorf("invalid --socket-mark %q: expected a non-zero integer such as 0x2023", raw)
	}
	parsed := int(value)
	return &parsed, nil
}

func validateSelfTestWireGuardKey(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("WireGuard private key: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("WireGuard private key path %s is a directory", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("WireGuard private key file %s is accessible by group/others; require mode 0600 or stricter", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read WireGuard private key: %w", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("WireGuard private key file must contain one standard base64 32-byte key")
	}
	return nil
}
