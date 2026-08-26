package models

import "time"

// Status represents the health status of a network check.
type Status string

const (
	StatusOK    Status = "OK"
	StatusWarn  Status = "WARN"
	StatusError Status = "ERROR"
)

// MeasurementQuality describes how trustworthy and complete the measurement setup was.
// It is deliberately separate from Diagnosis and is not a probability of censorship.
type MeasurementQuality struct {
	Grade                       string   `json:"grade"` // A, B, C, D
	InterfaceBound              bool     `json:"interface_bound"`
	InterfaceObserved           bool     `json:"interface_observed"`
	LocalInterceptionPossible   bool     `json:"local_interception_possible"`
	ConnectivityControlOK       bool     `json:"connectivity_control_ok"`
	ConnectivityScope           string   `json:"connectivity_scope"` // host_routing or selected_interface
	DNSHTTPSControlsMin         int      `json:"dns_https_controls_min"`
	UDPControlReliable          bool     `json:"udp_control_reliable"`
	QUICControlsTotal           int      `json:"quic_controls_total"`
	QUICControlsSuccessful      int      `json:"quic_controls_successful"`
	WireGuardControlsTotal      int      `json:"wireguard_controls_total"`
	WireGuardControlsSuccessful int      `json:"wireguard_controls_successful"`
	ConsistentProbeGroups       int      `json:"consistent_probe_groups"`
	ProbeGroupsEvaluated        int      `json:"probe_groups_evaluated"`
	ConsistencyRatio            float64  `json:"consistency_ratio"` // observed repeatability ratio, not confidence
	Limitations                 []string `json:"limitations,omitempty"`
}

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
	Measurement  MeasurementQuality     `json:"measurement_quality"`
	Metadata     map[string]string      `json:"metadata,omitempty"`
}

// FilterLevel is a coarse classification of observed filtering signals.
type FilterLevel string

const (
	FilterLevelNone   FilterLevel = "NONE"
	FilterLevelDNS    FilterLevel = "DNS_ANSWER_INTERFERENCE"
	FilterLevelL3     FilterLevel = "SELECTIVE_IP_REACHABILITY"
	FilterLevelL4     FilterLevel = "UDP_IMPAIRMENT"
	FilterLevelL7     FilterLevel = "TLS_INTERFERENCE"
	FilterLevelHybrid FilterLevel = "MULTIPLE_FILTERING_SIGNALS"
)

// SNITestResult records a comparative TLS/SNI probe outcome.
type SNITestResult struct {
	TargetIP      string `json:"target_ip"`
	TargetName    string `json:"target_name"`
	SNI           string `json:"sni"`
	Success       bool   `json:"success"`
	ErrorType     string `json:"error_type"` // RESET, TIMEOUT, EOF, TLS_ERROR, TCP_ERROR, NONE
	ErrorMsg      string `json:"error_msg,omitempty"`
	HTTPStatus    int    `json:"http_status,omitempty"`
	Attempts      int    `json:"attempts,omitempty"`
	ResetObserved bool   `json:"reset_observed,omitempty"`
}

// L3PortProbeResult records protocol and port reachability for an IP.
type L3PortProbeResult struct {
	Target     string `json:"target"`
	TargetName string `json:"target_name"`
	Protocol   string `json:"protocol"`
	Status     string `json:"status"` // OK, TIMEOUT, REJECT, UNREACHABLE, NO_RESP, ERROR
	LatencyMs  int64  `json:"latency_ms,omitempty"`
	ErrorMsg   string `json:"error_msg,omitempty"`
}

// EndpointTTLProbe contains only endpoint TTL observations and a rough hop estimate.
type EndpointTTLProbe struct {
	Target        string `json:"target"`
	ResponseTTL   int    `json:"response_ttl"`
	EstimatedHops int    `json:"estimated_hops"`
	Description   string `json:"description"`
}

// DirectServiceProbe records each protocol stage separately.
type DirectServiceProbe struct {
	Domain                string `json:"domain"`
	ResolvedIP            string `json:"resolved_ip"`
	ResolutionSource      string `json:"resolution_source,omitempty"` // bound_dns, system_dns, manifest_fallback
	ResolutionError       string `json:"resolution_error,omitempty"`
	ResolutionSuspect     bool   `json:"resolution_suspect,omitempty"`
	Status                string `json:"status"`
	HTTPStatus            int    `json:"http_status,omitempty"`
	LatencyMs             int64  `json:"latency_ms,omitempty"`
	ErrorMsg              string `json:"error_msg,omitempty"`
	EndToEndFailed        bool   `json:"end_to_end_failed"` // end-to-end probe failure only; not a censorship conclusion
	FailureInterpretation string `json:"failure_interpretation,omitempty"`
	FailureStage          string `json:"failure_stage,omitempty"` // DNS, TCP, TLS, HTTP
	ErrorClass            string `json:"error_class,omitempty"`
	TCPConnected          bool   `json:"tcp_connected"`
	TLSCompleted          bool   `json:"tls_completed"`
	HTTPCompleted         bool   `json:"http_completed"`
	ResetObserved         bool   `json:"reset_observed,omitempty"`
	Attempts              int    `json:"attempts,omitempty"`
}

// DNSHTTPSControl is one encrypted DNS-over-HTTPS comparison source.
type DNSHTTPSControl struct {
	Provider string   `json:"provider"`
	IPs      []string `json:"ips,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// DNSIntegrityProbe compares plaintext DNS on the tested egress with independent HTTPS DNS controls.
type DNSIntegrityProbe struct {
	Domain             string            `json:"domain"`
	Family             string            `json:"family"`
	Suspected          bool              `json:"suspected_group"`
	PlainSource        string            `json:"plain_source"`
	PlainIPs           []string          `json:"plain_ips,omitempty"`
	HTTPSControls      []DNSHTTPSControl `json:"https_controls,omitempty"`
	SuccessfulControls int               `json:"successful_controls"`
	Divergent          bool              `json:"divergent"`
	SinkMember         bool              `json:"converged_sink_member"`
	PlainError         string            `json:"plain_error,omitempty"`
}

// ProbeFlow records an observed runtime TCP or UDP socket tuple for a specific active probe.
// It is correlation metadata only; it does not attribute packet origin or censorship.
type ProbeFlow struct {
	ProbeID    string `json:"probe_id"`
	ProbeKind  string `json:"probe_kind"`
	ProbeLabel string `json:"probe_label"`
	Protocol   string `json:"protocol"`
	LocalIP    string `json:"local_ip"`
	LocalPort  uint16 `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint16 `json:"remote_port"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at,omitempty"`
}

// ProbeIntent records a TCP connection attempt that failed before net.Conn was
// available. It has no trusted local 4-tuple and therefore supports only weaker
// PCAP correlation when a unique matching captured SYN is present.
type ProbeIntent struct {
	ProbeID    string `json:"probe_id"`
	ProbeKind  string `json:"probe_kind"`
	ProbeLabel string `json:"probe_label"`
	Protocol   string `json:"protocol"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort uint16 `json:"remote_port"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at"`
	Outcome    string `json:"outcome"`
}

// TCPResetEvidence is an observed TCP RST from a packet capture. It deliberately
// does not claim that the reset was injected by a middlebox.
type TCPResetEvidence struct {
	Timestamp         string  `json:"timestamp"`
	SrcIP             string  `json:"src_ip"`
	DstIP             string  `json:"dst_ip"`
	SrcPort           uint16  `json:"src_port"`
	DstPort           uint16  `json:"dst_port"`
	TTL               int     `json:"ttl"`
	Seq               uint32  `json:"seq"`
	Ack               uint32  `json:"ack"`
	AckFlag           bool    `json:"ack_flag"`
	BaselineTTL       int     `json:"baseline_ttl,omitempty"`
	BaselineSamples   int     `json:"baseline_samples,omitempty"`
	TTLDelta          int     `json:"ttl_delta,omitempty"`
	TTLAnomaly        bool    `json:"ttl_anomaly"`
	TriggerDelayMs    float64 `json:"trigger_delay_ms,omitempty"`
	SequenceRelation  string  `json:"sequence_relation,omitempty"`
	SequencePlausible bool    `json:"sequence_plausible"`
	Attribution       string  `json:"attribution"` // always unattributed without an explicit validated attribution model
	ProbeID           string  `json:"probe_id,omitempty"`
	ProbeKind         string  `json:"probe_kind,omitempty"`
	ProbeLabel        string  `json:"probe_label,omitempty"`
	FlowMatch         string  `json:"flow_match,omitempty"` // exact_4tuple_time or unique_remote_intent_syn_time
	PriorSYNObserved  bool    `json:"prior_syn_observed"`
}

// UDPProbeEvidence is a captured IPv4/UDP datagram correlated to one runtime
// diagnostic probe. ProtocolHint is observational only; lack of a response is
// never promoted to censorship by the PCAP parser itself.
type UDPProbeEvidence struct {
	Timestamp    string `json:"timestamp"`
	Direction    string `json:"direction"` // outbound, inbound
	SrcIP        string `json:"src_ip"`
	DstIP        string `json:"dst_ip"`
	SrcPort      uint16 `json:"src_port"`
	DstPort      uint16 `json:"dst_port"`
	PayloadBytes int    `json:"payload_bytes"`
	ProbeID      string `json:"probe_id"`
	ProbeKind    string `json:"probe_kind"`
	ProbeLabel   string `json:"probe_label"`
	FlowMatch    string `json:"flow_match"` // exact_udp_tuple_time
	ProtocolHint string `json:"protocol_hint,omitempty"`
	RawPayload   []byte `json:"-"`
}

// PCAPAnalysis contains packet-level observations from a classic PCAP savefile.
type PCAPAnalysis struct {
	Path               string             `json:"path,omitempty"`
	LinkType           uint32             `json:"link_type"`
	LinkTypeName       string             `json:"link_type_name"`
	PacketsParsed      int                `json:"packets_parsed"`
	IPv4TCPPackets     int                `json:"ipv4_tcp_packets"`
	IPv4UDPPackets     int                `json:"ipv4_udp_packets"`
	ResetCount         int                `json:"reset_count"`
	TTLAnomalyCount    int                `json:"ttl_anomaly_count"`
	ResetEvents        []TCPResetEvidence `json:"reset_events,omitempty"`
	ProbeFlows         []ProbeFlow        `json:"probe_flows,omitempty"`
	ProbeIntents       []ProbeIntent      `json:"probe_intents,omitempty"`
	CorrelatedResets   int                `json:"correlated_resets"`
	ExactCorrelations  int                `json:"exact_correlations"`
	IntentCorrelations int                `json:"intent_correlations"`
	UDPEvidence        []UDPProbeEvidence `json:"udp_probe_events,omitempty"`
	CorrelatedUDP      int                `json:"correlated_udp_packets"`
	UnsupportedPackets int                `json:"unsupported_packets,omitempty"`
	TruncatedPackets   int                `json:"truncated_packets,omitempty"`
	Conclusion         string             `json:"conclusion"`
	Limitations        []string           `json:"limitations,omitempty"`
}

// QUICProbe compares HTTPS over TCP with HTTP/3 over QUIC to the same domain/IP.
type QUICProbe struct {
	Domain     string `json:"domain"`
	ResolvedIP string `json:"resolved_ip"`
	Port       int    `json:"port"`
	TCPHTTPSOK bool   `json:"tcp_https_ok"`
	HTTP3OK    bool   `json:"http3_ok"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Attempts   int    `json:"attempts"`
	Status     string `json:"status"` // OK, QUIC_TRANSPORT_FAILURE, BASELINE_FAILURE, INCONSISTENT, PROTOCOL_ERROR
	ErrorClass string `json:"error_class,omitempty"`
	ErrorMsg   string `json:"error_msg,omitempty"`
}

// WireGuardProbe records an authenticated WireGuard handshake differential.
// A failed handshake remains ambiguous between responder failure/misconfiguration
// and path filtering, even when the same-IP TCP/TLS baseline succeeds.
type WireGuardProbe struct {
	Name            string `json:"name"`
	Endpoint        string `json:"endpoint"`
	BaselineTLSName string `json:"baseline_tls_name"`
	BaselineTCPPort int    `json:"baseline_tcp_port"`
	BaselineOK      bool   `json:"baseline_ok"`
	HandshakeOK     bool   `json:"handshake_ok"`
	Attempts        int    `json:"attempts"`
	Status          string `json:"status"` // OK, NO_HANDSHAKE_RESPONSE, BASELINE_FAILURE, INCONSISTENT, CONFIG_ERROR
	ErrorMsg        string `json:"error_msg,omitempty"`
}

// DPIState describes observations and conservative inferences from censorship probes.
type DPIState struct {
	Interface                    string               `json:"interface,omitempty"`
	DifferentialSignalObserved   bool                 `json:"differential_signal_observed"`
	FilterLevel                  FilterLevel          `json:"filter_level"`
	SelectiveIPFiltering         bool                 `json:"selective_ip_filtering"`
	ContextualTLSInterference    bool                 `json:"contextual_tls_interference"`
	DNSAnswerInterference        bool                 `json:"dns_answer_interference"`
	DNSInterferenceIP            string               `json:"dns_interference_ip,omitempty"`
	DNSInterferenceScope         string               `json:"dns_interference_scope,omitempty"`
	L4UDPRestricted              bool                 `json:"l4_udp_restricted"` // DNS UDP/53 differential only
	QUICRestricted               bool                 `json:"quic_restricted"`
	QUICProbeReliable            bool                 `json:"quic_probe_reliable"`
	WireGuardHandshakeImpairment bool                 `json:"wireguard_handshake_impairment"`
	WireGuardProbeReliable       bool                 `json:"wireguard_probe_reliable"`
	UDPProbeReliable             bool                 `json:"udp_probe_reliable"`
	SNIBlocking                  bool                 `json:"sni_blocking"`
	SNIControlPassed             bool                 `json:"sni_control_passed"`
	InconsistentSNI              bool                 `json:"inconsistent_sni"`
	RawResetObserved             bool                 `json:"raw_reset_observed"`
	RawResetServerPort           int                  `json:"raw_reset_server_port,omitempty"`
	RawResetCount                int                  `json:"raw_reset_count,omitempty"`
	EgressBound                  bool                 `json:"egress_bound"`
	EgressCaptureObserved        bool                 `json:"egress_capture_observed"`
	LocalInterceptionPossible    bool                 `json:"local_interception_possible"`
	PathVerification             string               `json:"path_verification,omitempty"` // host_routing, interface_bound_only, interface_observed
	EgressNote                   string               `json:"egress_note,omitempty"`
	DirectProbes                 []DirectServiceProbe `json:"direct_probes,omitempty"`
	DNSIntegrity                 []DNSIntegrityProbe  `json:"dns_integrity,omitempty"`
	QUICProbes                   []QUICProbe          `json:"quic_probes,omitempty"`
	WireGuardProbes              []WireGuardProbe     `json:"wireguard_probes,omitempty"`
	SNIResults                   []SNITestResult      `json:"sni_results,omitempty"`
	PortProbes                   []L3PortProbeResult  `json:"port_probes,omitempty"`
	EndpointTTLProbes            []EndpointTTLProbe   `json:"endpoint_ttl_probes,omitempty"`
	PCAP                         *PCAPAnalysis        `json:"pcap_analysis,omitempty"`
	Evidence                     []string             `json:"evidence,omitempty"`
	Warnings                     []string             `json:"warnings,omitempty"`
	Summary                      string               `json:"summary,omitempty"`
}

// DNSConfiguration holds DNS-related settings and status.
type DNSConfiguration struct {
	Resolvers       []string               `json:"resolvers"`
	Search          []string               `json:"search"`
	IsLocalResolver bool                   `json:"is_local_resolver"`
	Servers         []string               `json:"servers"`
	Options         map[string]interface{} `json:"options,omitempty"`
}

type VPNState struct {
	Interfaces         []string `json:"interfaces"`
	Daemons            []string `json:"daemons"`
	IsActive           bool     `json:"is_active"`
	DefaultRouteViaVPN bool     `json:"default_route_via_vpn"`
	SplitTunnel        bool     `json:"split_tunnel"`
	Mode               string   `json:"mode"` // Full, Split, Policy/Unknown, None
}

// ProxyState describes observed proxy processes and transparent interception rules.
type ProxyState struct {
	HasTPROXY      bool   `json:"has_tproxy"`
	HasRedirect    bool   `json:"has_redirect"`
	InterceptPorts []int  `json:"intercept_ports"`
	SuspectedProxy string `json:"suspected_proxy"`
}

// RoutingState describes advanced routing configurations.
type RoutingState struct {
	MultipleDefaultRoutes bool     `json:"multiple_default_routes"`
	PolicyRouting         bool     `json:"policy_routing"`
	CustomTables          []int    `json:"custom_tables"`
	CustomTableNames      []string `json:"custom_table_names,omitempty"`
	Rules                 []string `json:"rules,omitempty"`
}

// SystemState describes global system network parameters.
type SystemState struct {
	IPForward      bool    `json:"ip_forward"`
	ConntrackUsage float64 `json:"conntrack_usage"`
	ConntrackMax   int     `json:"conntrack_max"`
	ConntrackCount int     `json:"conntrack_count"`
}

// ConnectivityStatus describes measured host connectivity.
type ConnectivityStatus struct {
	IsOnline             bool                     `json:"is_online"` // host-routing connectivity
	DNSWorks             bool                     `json:"dns_works"` // host-routing resolver
	SelectedEgressTested bool                     `json:"selected_egress_tested"`
	SelectedEgressOnline bool                     `json:"selected_egress_online"`
	SelectedEgressDNS    bool                     `json:"selected_egress_dns_works"`
	Latencies            map[string]time.Duration `json:"latencies"`
	Extra                map[string]interface{}   `json:"extra,omitempty"`
}

// FirewallState describes local firewall observations.
type FirewallState struct {
	Enabled       bool                   `json:"enabled"`
	Rules         []string               `json:"rules"`
	Policy        string                 `json:"policy"`
	HasDropRules  bool                   `json:"has_drop_rules"`
	HasOutputDrop bool                   `json:"has_output_drop"`
	HasRedirects  bool                   `json:"has_redirects"`
	HasTProxy     bool                   `json:"has_tproxy"`
	TableRules    map[string][]string    `json:"table_rules,omitempty"`
	Extra         map[string]interface{} `json:"extra,omitempty"`
}

// CheckResult represents the outcome of a single network health check.
type CheckResult struct {
	ID       string                 `json:"id,omitempty"`
	Name     string                 `json:"name"`
	Status   Status                 `json:"status"`
	Message  string                 `json:"message"`
	Details  map[string]interface{} `json:"details,omitempty"`
	Severity int                    `json:"severity"`
}

// Diagnosis represents ranked rule matches. EvidenceScore is a rule-ranking value, not a statistical probability.
type Diagnosis struct {
	PrimaryCause    Cause                  `json:"primary_cause"`
	SecondaryCauses []Cause                `json:"secondary_causes,omitempty"`
	EvidenceScore   float64                `json:"evidence_score"`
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
