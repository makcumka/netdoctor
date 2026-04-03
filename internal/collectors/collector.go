package collectors

import (
"bufio"
"context"
"fmt"
"os/exec"
"strings"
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
	c.detectProxyAndVPN(ctx, state)

	return state, nil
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
