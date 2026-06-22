package models

import "time"

// Status represents the health status of a network check.
type Status string

const (
	StatusOK    Status = "OK"
	StatusWarn  Status = "WARN"
	StatusError Status = "ERROR"
)

// NetworkState represents the current state of host network configuration.
type NetworkState struct {
	Interfaces   map[string]interface{} `json:"interfaces"`
	Routes       []interface{}          `json:"routes"`
	DNS          DNSConfiguration       `json:"dns"`
	Connectivity ConnectivityStatus     `json:"connectivity"`
	Firewall     FirewallState          `json:"firewall"`
	VPN          VPNState               `json:"vpn"`
	Proxy        ProxyState             `json:"proxy"`
	Routing      RoutingState           `json:"routing"`
	System       SystemState            `json:"system"`
	DPI          DPIState               `json:"dpi"`
	Metadata     map[string]string      `json:"metadata,omitempty"`
}

// DPIState describes the status of Deep Packet Inspection checks.
type DPIState struct {
	TCP1620Block bool `json:"tcp_1620_block"` // Protocol whitelist block (TCP 16-20)
	SNIBlocking  bool `json:"sni_blocking"`   // SNI specific blocking
}

// DNSConfiguration holds DNS-related settings and status.
type DNSConfiguration struct {
	Resolvers  []string               `json:"resolvers"`
	Search     []string               `json:"search"`
	IsHijacked bool                   `json:"is_hijacked"`
	Servers    []string               `json:"servers"` // Detailed server list
	Options    map[string]interface{} `json:"options,omitempty"`
}

type VPNState struct {
	Interfaces         []string `json:"interfaces"` // e.g., ["tun0", "wg0"]
	Daemons            []string `json:"daemons"`    // e.g., ["openvpn", "tailscaled"]
	IsActive           bool     `json:"is_active"`
	DefaultRouteViaVPN bool     `json:"default_route_via_vpn"`
	SplitTunnel        bool     `json:"split_tunnel"`
	Mode               string   `json:"mode"` // "Full", "Split", or "None"
}

// ProxyState describes traffic interception and proxy server status.
type ProxyState struct {
	HasTPROXY      bool   `json:"has_tproxy"`
	HasRedirect    bool   `json:"has_redirect"`
	InterceptPorts []int  `json:"intercept_ports"`
	SuspectedProxy string `json:"suspected_proxy"` // "xray", "clash", "unknown"
}

// RoutingState describes advanced routing configurations.
type RoutingState struct {
	MultipleDefaultRoutes bool     `json:"multiple_default_routes"`
	PolicyRouting         bool     `json:"policy_routing"`
	CustomTables          []int    `json:"custom_tables"`
	Rules                 []string `json:"rules,omitempty"`
}

// SystemState describes global system network parameters.
type SystemState struct {
	IPForward      bool    `json:"ip_forward"`
	ConntrackUsage float64 `json:"conntrack_usage"` // 0.0 - 1.0 (percentage)
	ConntrackMax   int     `json:"conntrack_max"`
	ConntrackCount int     `json:"conntrack_count"`
}

// ConnectivityStatus describes the reachability of external endpoints.
type ConnectivityStatus struct {
	IsOnline  bool                     `json:"is_online"`
	DNSWorks  bool                     `json:"dns_works"`
	Latencies map[string]time.Duration `json:"latencies"`
	Extra     map[string]interface{}   `json:"extra,omitempty"`
}

// FirewallState describes the status of local firewall rules.
type FirewallState struct {
	Enabled      bool                   `json:"enabled"`
	Rules        []string               `json:"rules"` // Changed to string for displayable rules
	Policy       string                 `json:"policy"`
	HasDropRules bool                   `json:"has_drop_rules"`
	HasRedirects bool                   `json:"has_redirects"`
	HasTProxy    bool                   `json:"has_tproxy"`
	TableRules   map[string][]string    `json:"table_rules,omitempty"` // For expert mode
	Extra        map[string]interface{} `json:"extra,omitempty"`
}

// CheckResult represents the outcome of a single network health check.
type CheckResult struct {
	ID       string                 `json:"id,omitempty"`
	Name     string                 `json:"name"`
	Status   Status                 `json:"status"`
	Message  string                 `json:"message"`
	Details  map[string]interface{} `json:"details,omitempty"`
	Severity int                    `json:"severity"` // 0: Info, 1: Low, 2: Medium, 3: High, 4: Critical
}

// Diagnosis represents the final analysis of network issues.
type Diagnosis struct {
	PrimaryCause    Cause                  `json:"primary_cause"`
	SecondaryCauses []Cause                `json:"secondary_causes,omitempty"`
	Confidence      float64                `json:"confidence"` // 0.0 - 1.0
	Explanation     string                 `json:"explanation"`
	RawData         map[string]interface{} `json:"raw_data,omitempty"`
}

// Cause represents a potential network issue identifier.
type Cause struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	RootCause      string   `json:"root_cause"`
	Evidence       []string `json:"evidence"`
	FixSuggestions []string `json:"fix_suggestions"`
	FixAction      string   `json:"fix_action,omitempty"`
	FixArgs        []string `json:"fix_args,omitempty"`
	Score          float64  `json:"score"`
}
