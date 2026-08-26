package detection

import (
	"sort"
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

// VPNDetector handles detection of VPN/TUN interfaces and routing mode.
type VPNDetector struct{}

func NewVPNDetector() *VPNDetector { return &VPNDetector{} }

func (d *VPNDetector) Detect(state *models.NetworkState) models.VPNState {
	vpn := models.VPNState{Interfaces: []string{}, Daemons: []string{}, Mode: "None"}
	ssOutput := strings.ToLower(state.Metadata["ss_output"])
	for _, daemon := range []string{"wireguard", "openvpn", "tailscaled", "zerotier", "charon", "anyconnect", "forticlientssl"} {
		if strings.Contains(ssOutput, daemon) {
			vpn.Daemons = append(vpn.Daemons, daemon)
			vpn.IsActive = true
		}
	}

	interfaceNames := make(map[string]bool)
	if ifaces, ok := state.Interfaces["parsed"].(map[string][]string); ok {
		for name := range ifaces {
			interfaceNames[name] = true
		}
	}
	if ifaces, ok := state.Interfaces["parsed_ipv6"].(map[string][]string); ok {
		for name := range ifaces {
			interfaceNames[name] = true
		}
	}
	if links, ok := state.Interfaces["link_up"].(map[string]bool); ok {
		for name := range links {
			interfaceNames[name] = true
		}
	}
	for name := range interfaceNames {
		if isVPNInterface(name) {
			vpn.Interfaces = append(vpn.Interfaces, name)
			vpn.IsActive = true
		}
	}
	sort.Strings(vpn.Interfaces)
	sort.Strings(vpn.Daemons)
	if !vpn.IsActive {
		return vpn
	}

	mainDefaultViaVPN := false
	anyRouteViaVPN := false
	for _, raw := range state.Routes {
		route, _ := raw.(string)
		for _, iface := range vpn.Interfaces {
			if strings.Contains(route, "dev "+iface) {
				anyRouteViaVPN = true
				if strings.HasPrefix(strings.TrimSpace(route), "default ") {
					mainDefaultViaVPN = true
				}
			}
		}
	}
	for _, route := range strings.Split(state.Metadata["ip6_route"], "\n") {
		for _, iface := range vpn.Interfaces {
			if strings.Contains(route, "dev "+iface) {
				anyRouteViaVPN = true
				if strings.HasPrefix(strings.TrimSpace(route), "default ") {
					mainDefaultViaVPN = true
				}
			}
		}
	}

	allRoutes := state.Metadata["ip_route_all"]
	if allRoutes != "" {
		for _, line := range strings.Split(allRoutes, "\n") {
			for _, iface := range vpn.Interfaces {
				if strings.Contains(line, "dev "+iface) {
					anyRouteViaVPN = true
				}
			}
		}
	}

	vpn.DefaultRouteViaVPN = mainDefaultViaVPN
	switch {
	case mainDefaultViaVPN && !state.Routing.PolicyRouting:
		vpn.Mode = "Full"
		vpn.SplitTunnel = false
	case state.Routing.PolicyRouting && anyRouteViaVPN:
		vpn.Mode = "Policy/Unknown"
		vpn.SplitTunnel = true
	case anyRouteViaVPN:
		vpn.Mode = "Split"
		vpn.SplitTunnel = true
	default:
		vpn.Mode = "InterfaceOnly/Unknown"
		vpn.SplitTunnel = false
	}
	return vpn
}

func isVPNInterface(name string) bool {
	for _, prefix := range []string{"tun", "wg", "tap", "ppp", "ipsec", "nord", "tailscale", "forti", "anyconnect"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
