package detection

import (
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

// VPNDetector handles detection of VPN interfaces and routing configurations.
type VPNDetector struct{}

func NewVPNDetector() *VPNDetector {
	return &VPNDetector{}
}

// Detect analyzes the network state to identify VPN tunnels and their operational mode.
func (d *VPNDetector) Detect(state *models.NetworkState) models.VPNState {
	vpn := models.VPNState{
		Interfaces: []string{},
		Daemons:    []string{},
		Mode:       "None",
	}

	ssOutput := strings.ToLower(state.Metadata["ss_output"])
	vpnDaemons := []string{"wireguard", "openvpn", "tailscaled", "zerotier", "charon", "anyconnect", "forticlientssl"}
	for _, d := range vpnDaemons {
		if strings.Contains(ssOutput, d) {
			vpn.Daemons = append(vpn.Daemons, d)
			vpn.IsActive = true
		}
	}

	// 1. Find VPN interfaces (tun, wg, tap)
	ifacesRaw := state.Interfaces["parsed"]
	ifaces, ok := ifacesRaw.(map[string][]string)
	if ok {
		for name := range ifaces {
			if isVPNInterface(name) {
				vpn.Interfaces = append(vpn.Interfaces, name)
				vpn.IsActive = true
			}
		}
	}

	if !vpn.IsActive {
		return vpn
	}

	// 2. Identify Routing Mode (Full vs Split)
	vpnHasRoute := false
	defaultViaVPN := false

	for _, r := range state.Routes {
		routeStr, ok := r.(string)
		if !ok {
			continue
		}

		// Check if any route is going through a VPN interface
		for _, vpnIface := range vpn.Interfaces {
			if strings.Contains(routeStr, "dev "+vpnIface) {
				vpnHasRoute = true
				if strings.HasPrefix(routeStr, "default via") {
					defaultViaVPN = true
				}
			}
		}
	}

	if vpnHasRoute {
		vpn.DefaultRouteViaVPN = defaultViaVPN
	}

	if vpn.IsActive {
		if defaultViaVPN {
			vpn.Mode = "Full"
			vpn.SplitTunnel = false
		} else {
			vpn.Mode = "Split"
			vpn.SplitTunnel = true
		}
	}

	return vpn
}

func isVPNInterface(name string) bool {
	prefixes := []string{"tun", "wg", "tap", "ppp", "ipsec", "nord", "tailscale", "forti", "anyconnect"}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
