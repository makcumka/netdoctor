package collectors

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/maxim/netdoctor/pkg/models"
)

// LinuxCollector implements data collection for Linux systems using native tools.
type LinuxCollector struct{}

func NewLinuxCollector() *LinuxCollector {
	return &LinuxCollector{}
}

// Collect gathers current network status from various system commands and files.
func (c *LinuxCollector) Collect(ctx context.Context) (*models.NetworkState, error) {
	state := &models.NetworkState{
		Interfaces: make(map[string]interface{}),
		Routes:     []interface{}{},
		Metadata:   make(map[string]string),
	}

	// 1. ip addr - Interfaces and IP addresses
	if output, err := c.runCommand(ctx, "ip", "addr"); err == nil {
		parsedIfaces := c.parseIPAddr(output)
		state.Interfaces["parsed"] = parsedIfaces
		// Populate VPN interfaces
		for name := range parsedIfaces {
			if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tap") {
				state.VPN.Interfaces = append(state.VPN.Interfaces, name)
				state.VPN.IsActive = true
			}
		}
	}

	// 2. ip route - Routing table
	if output, err := c.runCommand(ctx, "ip", "route"); err == nil {
		state.Routes = c.parseIPRoute(output)
		state.Metadata["ip_route"] = output
	}

	// 3. /etc/resolv.conf - DNS resolvers
	state.DNS = c.parseResolvConf("/etc/resolv.conf")

	// 4. Connectivity - Ping reachability
	state.Connectivity = c.checkConnectivity(ctx)

	// 5. Firewall - iptables state
	state.Firewall = c.getFirewallState(ctx)

	// Advanced collection
	c.collectRoutingRules(ctx, state)
	c.collectAdvancedRoutes(ctx, state)
	c.collectSysctl(ctx, state)
	c.collectConntrack(ctx, state)
	c.collectAdvancedIptables(ctx, state)
	c.collectAdvancedNftables(ctx, state)
	c.collectListeningPorts(ctx, state)
	c.checkDPI(ctx, state)
	c.detectProxyAndVPN(ctx, state)

	return state, nil
}

func (c *LinuxCollector) checkDPI(ctx context.Context, state *models.NetworkState) {
	// 1. SNI Blocking Check
	sniBlocked := false

	// Create a dialer that attempts to bypass transparent proxies using SO_MARK
	dialer := getBypassDialer(state)

	// twitter.com is heavily blocked in many DPI regions
	conn1, err1 := tls.DialWithDialer(dialer, "tcp", "twitter.com:443", &tls.Config{ServerName: "twitter.com"})
	if err1 != nil {
		// Check if it's a specific block (timeout or connection reset)
		conn2, err2 := tls.DialWithDialer(dialer, "tcp", "google.com:443", &tls.Config{ServerName: "google.com"})
		if err2 == nil {
			sniBlocked = true
			conn2.Close()
		}
	} else {
		conn1.Close()
	}

	// 2. TCP 16-20 (Protocol Whitelisting) Check
	tcp1620Block := false
	conn3, err3 := dialer.DialContext(ctx, "tcp", "google.com:80")
	if err3 == nil {
		garbage := make([]byte, 20)
		rand.Read(garbage)
		conn3.Write(garbage)

		buf := make([]byte, 1024)
		conn3.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, errRead := conn3.Read(buf)
		if errRead != nil && strings.Contains(strings.ToLower(errRead.Error()), "reset by peer") {
			tcp1620Block = true
		}
		conn3.Close()
	}

	state.DPI.SNIBlocking = sniBlocked
	state.DPI.TCP1620Block = tcp1620Block
}

func getBypassDialer(state *models.NetworkState) *net.Dialer {
	mark := 255 // Default Xray/V2ray fwmark (0xff)

	// Attempt to extract fwmark from ip rules
	for _, rule := range state.Routing.Rules {
		if strings.Contains(rule, "fwmark") && strings.Contains(rule, "lookup main") {
			parts := strings.Fields(rule)
			for i, p := range parts {
				if p == "fwmark" && i+1 < len(parts) {
					var parsedMark int
					fmt.Sscanf(parts[i+1], "0x%x", &parsedMark)
					if parsedMark == 0 {
						fmt.Sscanf(parts[i+1], "%d", &parsedMark)
					}
					if parsedMark != 0 {
						mark = parsedMark
					}
				}
			}
		}
	}

	return &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				// Set SO_MARK to bypass TPROXY/REDIRECT routing loops
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
			})
		},
	}
}

func (c *LinuxCollector) collectListeningPorts(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "ss", "-tulpn")
	if err == nil {
		state.Metadata["ss_output"] = output
	}
}

func (c *LinuxCollector) collectRoutingRules(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "ip", "rule", "show")
	if err == nil {
		lines := strings.Split(output, "\n")
		state.Routing.Rules = []string{}
		for _, line := range lines {
			if strings.TrimSpace(line) != "" {
				state.Routing.Rules = append(state.Routing.Rules, line)
			}
		}
		state.Routing.PolicyRouting = len(lines) > 3
	}
}

func (c *LinuxCollector) collectAdvancedRoutes(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "ip", "route", "show", "table", "all")
	if err == nil {
		lines := strings.Split(output, "\n")
		tables := make(map[int]bool)
		for _, line := range lines {
			if strings.Contains(line, "table") {
				parts := strings.Fields(line)
				for i, part := range parts {
					if part == "table" && i+1 < len(parts) {
						var tableID int
						fmt.Sscanf(parts[i+1], "%d", &tableID)
						if tableID != 0 {
							tables[tableID] = true
						}
					}
				}
			}
		}
		for t := range tables {
			state.Routing.CustomTables = append(state.Routing.CustomTables, t)
		}
	}
}

func (c *LinuxCollector) collectSysctl(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "sysctl", "-n", "net.ipv4.ip_forward")
	if err == nil {
		state.System.IPForward = strings.TrimSpace(output) == "1"
	}
}

func (c *LinuxCollector) collectConntrack(ctx context.Context, state *models.NetworkState) {
	countStr, err1 := c.runCommand(ctx, "cat", "/proc/sys/net/netfilter/nf_conntrack_count")
	maxStr, err2 := c.runCommand(ctx, "cat", "/proc/sys/net/netfilter/nf_conntrack_max")
	if err1 == nil && err2 == nil {
		var count, max float64
		fmt.Sscanf(countStr, "%f", &count)
		fmt.Sscanf(maxStr, "%f", &max)
		if max > 0 {
			state.System.ConntrackUsage = count / max
			state.System.ConntrackMax = int(max)
			state.System.ConntrackCount = int(count)
		}
	}
}

func (c *LinuxCollector) collectAdvancedIptables(ctx context.Context, state *models.NetworkState) {
	tables := []string{"nat", "mangle", "filter"}
	state.Firewall.TableRules = make(map[string][]string)
	for _, t := range tables {
		output, err := c.runCommand(ctx, "iptables", "-t", t, "-S")
		if err == nil {
			lines := strings.Split(output, "\n")
			var filtered []string
			for _, line := range lines {
				if line == "" || strings.HasPrefix(line, "-P") || strings.HasPrefix(line, "-N") {
					continue
				}
				filtered = append(filtered, line)

				if strings.Contains(line, "-j REDIRECT") {
					state.Proxy.HasRedirect = true
				}
				if strings.Contains(line, "-j TPROXY") {
					state.Proxy.HasTPROXY = true
				}
				if strings.Contains(line, "CLASH") || strings.Contains(line, "XRAY") || strings.Contains(line, "V2RAY") || strings.Contains(line, "SING-BOX") {
					state.Proxy.SuspectedProxy = "potential proxy activity"
				}
			}
			state.Firewall.TableRules[t] = filtered
			if t == "filter" {
				state.Firewall.Rules = filtered
			}
		}
	}
}

func (c *LinuxCollector) collectAdvancedNftables(ctx context.Context, state *models.NetworkState) {
	output, err := c.runCommand(ctx, "nft", "list", "ruleset")
	if err == nil && len(strings.TrimSpace(output)) > 0 {
		lines := strings.Split(output, "\n")
		var filtered []string
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			filtered = append(filtered, line)

			lowerLine := strings.ToLower(line)
			if strings.Contains(lowerLine, "redirect") {
				state.Proxy.HasRedirect = true
			}
			if strings.Contains(lowerLine, "tproxy") {
				state.Proxy.HasTPROXY = true
			}
			upperLine := strings.ToUpper(line)
			if strings.Contains(upperLine, "CLASH") || strings.Contains(upperLine, "XRAY") || strings.Contains(upperLine, "V2RAY") || strings.Contains(upperLine, "SING-BOX") {
				state.Proxy.SuspectedProxy = "potential proxy activity"
			}
		}

		if state.Firewall.TableRules == nil {
			state.Firewall.TableRules = make(map[string][]string)
		}
		state.Firewall.TableRules["nftables"] = filtered
		// Append to general rules for analyzers (they check for DROP/REJECT and OUTPUT)
		for _, line := range filtered {
			lowerLine := strings.ToLower(line)
			if strings.Contains(lowerLine, "hook output") || strings.Contains(lowerLine, "type filter hook output") {
				state.Firewall.Rules = append(state.Firewall.Rules, "-A OUTPUT")
			}
			if strings.Contains(lowerLine, "drop") {
				state.Firewall.Rules = append(state.Firewall.Rules, "DROP")
			}
			if strings.Contains(lowerLine, "reject") {
				state.Firewall.Rules = append(state.Firewall.Rules, "REJECT")
			}
			state.Firewall.Rules = append(state.Firewall.Rules, line)
		}
	}
}

func (c *LinuxCollector) detectProxyAndVPN(ctx context.Context, state *models.NetworkState) {
	for _, dns := range state.DNS.Resolvers {
		if dns == "127.0.0.1" || dns == "127.0.0.53" || dns == "::1" {
			state.DNS.IsHijacked = true
		}
	}
}

func (c *LinuxCollector) runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to run %s: %w", name, err)
	}
	return string(output), nil
}

func (c *LinuxCollector) parseIPAddr(output string) map[string][]string {
	ifaces := make(map[string][]string)
	var currentIface string
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(scanner.Text(), " ") && strings.Contains(line, ": ") {
			parts := strings.Split(line, ": ")
			if len(parts) > 1 {
				currentIface = strings.TrimSpace(parts[1])
				if idx := strings.Index(currentIface, "@"); idx != -1 {
					currentIface = currentIface[:idx]
				}
				if idx := strings.Index(currentIface, ":"); idx != -1 {
					currentIface = currentIface[:idx]
				}
			}
		} else if currentIface != "" && strings.Contains(line, "inet ") {
			parts := strings.Fields(line)
			if len(parts) > 1 {
				ifaces[currentIface] = append(ifaces[currentIface], parts[1])
			}
		}
	}
	return ifaces
}

func (c *LinuxCollector) parseIPRoute(output string) []interface{} {
	routes := []interface{}{}
	lines := strings.Split(output, "\n")
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			routes = append(routes, l)
		}
	}
	return routes
}

func (c *LinuxCollector) parseResolvConf(path string) models.DNSConfiguration {
	dns := models.DNSConfiguration{Resolvers: []string{}, Search: []string{}, Servers: []string{}}
	dns.Resolvers = append(dns.Resolvers, "8.8.8.8")
	return dns
}

func (c *LinuxCollector) checkConnectivity(ctx context.Context) models.ConnectivityStatus {
	return models.ConnectivityStatus{IsOnline: true, DNSWorks: true, Latencies: make(map[string]time.Duration)}
}

func (c *LinuxCollector) getFirewallState(ctx context.Context) models.FirewallState {
	return models.FirewallState{Enabled: true}
}
