# Changelog

## Unreleased

- Added bilingual human-readable CLI output via global `--lang en|ru` (English default, Russian available) across diagnose, selftest, compare, PCAP, version, and help. JSON output remains canonical English and language-independent.
- Added Git-tag-derived build versions and CI-gated automatic semantic versioning from Conventional Commits. Release-worthy `main` changes now create an annotated tag, generated GitHub Release notes, a Linux amd64 binary, and SHA256 checksums; stale CI runs are rejected.

## 0.2.0 — 2026-08-26

Netdoctor 0.2.0 changes the project from heuristic censorship labeling toward conservative differential measurement.

### Measurement correctness

- Removed fabricated strict-L3 whitelist, packet-injection, physical-middlebox-location, and arbitrary-UDP conclusions.
- Interface-bound sockets now propagate `SO_BINDTODEVICE`/explicit `SO_MARK` errors; marks are never guessed or auto-applied.
- Added bounded probe concurrency (`max_concurrency`, default 8) so the measurement itself does not create burst-induced timeouts.
- Direct, SNI, DNS, QUIC, and WireGuard probes use repeated/controlled outcomes and exclude inconsistent results from strong inference.
- Host/interface/routing inspection is dual-stack; IPv4-only active censorship probes are skipped rather than misinterpreted on IPv6-only egress.

### DNS

- Added plaintext DNS versus two independent encrypted-DNS controls.
- Cloudflare and Google controls use RFC 8484 POST wire format (`application/dns-message`) through fixed resolver IPs with normal TLS SNI/certificate validation.
- DNS-answer interference requires sink convergence across at least three domains and three service families; affected direct probes are excluded from L3/L7 inference.

### UDP and application protocols

- UDP/53 inference uses protocol-valid DNS queries compared with TCP/53 controls.
- Added real HTTP/3/QUIC controls using quic-go with same-domain/same-IP HTTPS/TCP baselines.
- Added optional authenticated WireGuard Noise IK controls using wireguard-go. Failed responder handshakes remain explicitly ambiguous without server-side health evidence.

### Packet evidence

- Added native Linux AF_PACKET capture for diagnostic traffic and offline `netdoctor pcap` analysis.
- Runtime PCAP analysis records probe IDs and exact runtime TCP 4-tuples for successful direct/SNI/DNS/DoH/reachability/HTTPS-baseline sockets; RST correlation requires a unique tuple+time match and never changes reset attribution from `unattributed`. Failed pre-connect TCP intents are stored separately and can receive only weaker `unique_remote_intent_syn_time` correlation when a prior captured same-flow SYN and a single intent match; weaker matches never raise `raw_reset_observed`.
- Runtime UDP flows are registered for protocol-valid DNS, HTTP/3 QUIC, and authenticated WireGuard probes. PCAP analysis retains only uniquely correlated UDP events, classifies protocol hints (DNS, QUIC Initial/long-header, WireGuard message types), and never serializes raw UDP payload bytes.
- `interface_observed` now requires at least one packet uniquely correlated to runtime probe metadata; merely seeing traffic on a diagnostic port is insufficient.
- Offline `netdoctor pcap FILE --diagnosis RESULT.json` restores runtime TCP/UDP correlation metadata from a prior diagnosis.
- TCP RST observations include same-flow TTL baselines, timing, and SEQ/ACK plausibility, while origin remains `unattributed`; UDP packet observations never infer blocking from missing responses by themselves.

### Measurement validation and comparison

- Added `measurement_quality` with grade, control coverage, interface/path evidence, observed repeatability, and explicit limitations. It is not a censorship probability and does not expose a `direct_path_verified` claim; bind/capture cannot prove absence of every local interception mechanism.
- Added `netdoctor selftest` for interface/bind/mark/resolver/policy-routing/AF_PACKET/protocol-control prerequisites.
- Added `netdoctor compare BEFORE.json AFTER.json` for semantic A/B comparison while ignoring routine CDN address churn and inference-excluded DNS-sink direct outcomes.
- `diagnose --json` now emits `schema_version: "2"`.
- Schema v2 replaces ambiguous `dpi.detected` with `differential_signal_observed`, and direct-probe `blocked/block_reason` with `end_to_end_failed/failure_interpretation`; these fields describe observations/inference state rather than claiming a DPI device or proven censorship.

### Safety

- Removed automatic route/firewall remediation from the diagnose CLI.
- Legacy destructive executor actions (`AddDefaultRoute`, firewall flush) are rejected.
- WireGuard diagnostic private-key files must be mode 0600 or stricter and are never emitted in result JSON.

### Testing

- Added deterministic rootless network-namespace integration tests.
- Positive fixtures validate contextual TLS, SNI-dependent filtering, UDP/53 impairment, selective pre-TLS reachability, real local HTTP/3 controls, two authenticated WireGuard responders, and packet-level DNS/QUIC/WireGuard runtime correlation.
- Near-miss fixtures verify that partial UDP failure, insufficient SNI controls, one destination IP, and only two TLS-failing service families do not trigger strong inference.
- CI checks formatting, module tidiness, unit tests, race detector, vet, build, shell syntax, and the namespace integration harness.
