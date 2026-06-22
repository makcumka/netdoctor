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

	ssOutput := strings.ToLower(state.Metadata["ss_output"])

	hasXrayChain := strings.Contains(iptablesDump, "XRAY") || strings.Contains(iptablesDump, "V2RAY") || strings.Contains(ssOutput, "xray") || strings.Contains(ssOutput, "v2ray")
	hasClashChain := strings.Contains(iptablesDump, "CLASH") || strings.Contains(ssOutput, "clash")
	hasSingBox := strings.Contains(iptablesDump, "SING-BOX") || strings.Contains(ssOutput, "sing-box")
	hasSquid := strings.Contains(ssOutput, "squid") || strings.Contains(ssOutput, "3proxy")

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

	if hasSingBox {
		proxy.SuspectedProxy = "sing-box"
	} else if hasXrayChain {
		proxy.SuspectedProxy = "xray/v2ray"
	} else if hasClashChain {
		proxy.SuspectedProxy = "clash"
	} else if hasSquid {
		proxy.SuspectedProxy = "squid/3proxy"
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
