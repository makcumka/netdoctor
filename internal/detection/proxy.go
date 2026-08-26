package detection

import (
	"strings"

	"github.com/maxim/netdoctor/pkg/models"
)

type ProxyDetector struct{}

func NewProxyDetector() *ProxyDetector { return &ProxyDetector{} }

// Detect enriches, rather than replaces, proxy observations collected from iptables/nftables.
func (d *ProxyDetector) Detect(state *models.NetworkState) models.ProxyState {
	proxy := state.Proxy
	if proxy.InterceptPorts == nil {
		proxy.InterceptPorts = []int{}
	}
	if proxy.SuspectedProxy == "" {
		proxy.SuspectedProxy = "none"
	}

	rulesDump := strings.Join([]string{
		state.Metadata["iptables_save"],
		state.Metadata["nat_table"],
		state.Metadata["mangle_table"],
		state.Metadata["nft_ruleset"],
	}, "\n")
	upperRules := strings.ToUpper(rulesDump)
	ssOutput := strings.ToLower(state.Metadata["ss_output"])

	proxy.HasRedirect = proxy.HasRedirect || strings.Contains(strings.ToLower(rulesDump), "redirect")
	proxy.HasTPROXY = proxy.HasTPROXY || strings.Contains(strings.ToLower(rulesDump), "tproxy")

	hasSingBox := strings.Contains(upperRules, "SING-BOX") || strings.Contains(ssOutput, "sing-box")
	hasXray := strings.Contains(upperRules, "XRAY") || strings.Contains(upperRules, "V2RAY") || strings.Contains(ssOutput, "xray") || strings.Contains(ssOutput, "v2ray")
	hasClash := strings.Contains(upperRules, "CLASH") || strings.Contains(ssOutput, "clash")
	hasOther := strings.Contains(ssOutput, "squid") || strings.Contains(ssOutput, "3proxy")

	switch {
	case hasSingBox:
		proxy.SuspectedProxy = "sing-box"
	case hasXray:
		proxy.SuspectedProxy = "xray/v2ray"
	case hasClash:
		proxy.SuspectedProxy = "clash"
	case hasOther:
		proxy.SuspectedProxy = "squid/3proxy"
	case proxy.HasRedirect || proxy.HasTPROXY:
		proxy.SuspectedProxy = "unknown transparent proxy"
	default:
		proxy.SuspectedProxy = "none"
	}
	return proxy
}
