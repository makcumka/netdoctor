package detection

import (
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

type ProxyDetector struct{}

func NewProxyDetector() *ProxyDetector {
	return &ProxyDetector{}
}

func (d *ProxyDetector) Detect(state *models.NetworkState) models.ProxyState {
	proxy := models.ProxyState{
		InterceptPorts: []int{},
		SuspectedProxy: "none",
	}

	iptablesDump := state.Metadata["iptables_save"]
	if iptablesDump == "" {
		iptablesDump = state.Metadata["nat_table"] + state.Metadata["mangle_table"]
	}

	hasXrayChain := strings.Contains(iptablesDump, "XRAY") || strings.Contains(iptablesDump, "V2RAY")
	hasClashChain := strings.Contains(iptablesDump, "CLASH")

	proxy.HasRedirect = strings.Contains(iptablesDump, "-j REDIRECT")
	proxy.HasTPROXY = strings.Contains(iptablesDump, "-j TPROXY")

	commonXrayPorts := []int{1080, 1081, 12345}
	commonClashPorts := []int{7890, 7891, 7892}

	for _, port := range state.Proxy.InterceptPorts {
		for _, xPort := range commonXrayPorts {
			if port == xPort {
				hasXrayChain = true
			}
		}
		for _, cPort := range commonClashPorts {
			if port == cPort {
				hasClashChain = true
			}
		}
		proxy.InterceptPorts = append(proxy.InterceptPorts, port)
	}

	if hasXrayChain {
		proxy.SuspectedProxy = "xray"
	} else if hasClashChain {
		proxy.SuspectedProxy = "clash"
	} else if proxy.HasRedirect || proxy.HasTPROXY {
		proxy.SuspectedProxy = "unknown (transparent)"
	}

	localDNS := false
	for _, dns := range state.DNS.Resolvers {
		if dns == "127.0.0.1" || dns == "127.0.0.53" {
			localDNS = true
			break
		}
	}

	if (proxy.HasRedirect || proxy.HasTPROXY) && state.Routing.PolicyRouting && localDNS {
		if proxy.SuspectedProxy == "none" || proxy.SuspectedProxy == "unknown (transparent)" {
			proxy.SuspectedProxy = "highly probable transparent proxy (complex setup)"
		}
	}

	return proxy
}
