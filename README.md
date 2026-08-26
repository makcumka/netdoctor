# Netdoctor 🩺

Experimental Linux network-measurement CLI for diagnosing local routing problems and collecting comparative evidence of network filtering/DPI behavior.

> **Status:** research/diagnostic tool, not a censorship oracle. A timeout, TCP reset, or failed TLS handshake is recorded as an observation first. Netdoctor only promotes observations to filtering hypotheses when control probes provide a reproducible differential signal.

## What changed in the measurement model

Netdoctor deliberately separates **observations** from **inference**:

- `TCP_TIMEOUT` means the TCP connection timed out. It does **not** mean "ISP edge router dropped the packet".
- `TLS_TIMEOUT` means TCP connected but TLS did not complete. DPI is one possible explanation, not the only one.
- a socket `connection reset` is recorded as a reset. It is **not** called an injected/forged TSPU RST without packet-level evidence.
- endpoint ICMP TTL is shown only as an approximate path-length hint. It is **not** used to locate a middlebox.
- a strict foreign-IP whitelist is not inferred from failures of public endpoints. A reachable foreign control explicitly counts against that hypothesis.
- SNI filtering requires same-destination controls: control SNIs must succeed while multiple suspected SNIs reproducibly fail on multiple destination IPs.
- UDP filtering currently uses only protocol-valid DNS UDP/53 vs TCP/53 controls. Netdoctor does not generalize arbitrary UDP no-response to QUIC or WireGuard blocking.

## Features

- Real interface, route, policy-routing, DNS, firewall, conntrack and connectivity collection.
- Explicit `SO_BINDTODEVICE` binding for `-i/--interface`; invalid interfaces fail fast. Reports distinguish `interface_bound_only` from `interface_observed` (AF_PACKET capture), and neither is presented as proof that local TPROXY/policy routing was bypassed.
- No universal or auto-discovered proxy-bypass `SO_MARK` is applied. Netdoctor may report a candidate `fwmark ... lookup main`, but marks are host-specific and are applied only with explicit `--socket-mark`.
- Direct service probes preserve TCP → TLS → HTTP stages separately and repeat failures to reduce transient false positives.
- Plaintext DNS integrity comparison against two independent RFC 8484 DNS-over-HTTPS controls (Cloudflare and Google) on the same bound egress; converged sink answers across multiple unrelated suspected domains are treated as DNS-answer interference.
- Same-destination SNI comparison matrix with control and suspected SNI groups.
- Protocol-valid DNS UDP/53 vs TCP/53 differential probes.
- Real HTTP/3/QUIC probes with same-domain/same-IP HTTPS/TCP baselines; optional authenticated WireGuard Noise IK controls.
- `measurement_quality`, `selftest`, semantic A/B `compare`, and runtime/offline PCAP-to-probe correlation.
- Destination-context TLS inference: catches cases where real service endpoints fail during TLS but the same SNI succeeds against alternate destination IPs.
- JSON output with raw observations and evidence/limitations.
- Configurable probe manifest.

## Build and test

```bash
go test ./...
go test -race ./...
go vet ./...
go build -o netdoctor ./cmd/netdoctor
```

A deterministic integration harness re-enters a private network namespace. As an ordinary user it uses `unshare -Urn`; when invoked with elevated privileges it still creates a private network namespace before adding test addresses. It exercises positive and near-miss filtering scenarios plus real local HTTP/3 and authenticated WireGuard responders. With `AF_PACKET` enabled inside the namespace it also verifies runtime correlation of DNS, QUIC Initial/response traffic, WireGuard handshake initiation/response packets, and TCP RST observations without attributing their origin:

```bash
make integration
```

If `golangci-lint` is installed:

```bash
golangci-lint run
```

## Versioning and releases

Build versions are derived from Git tags rather than hardcoded in the Makefile:

```bash
make version
make build
```

On an exact `vMAJOR.MINOR.PATCH` tag, the binary reports that release version. Commits after a tag use a Git-derived development suffix. `VERSION=x.y.z make build` remains available as an explicit packaging override.

After the `ci` workflow succeeds for the current `main` HEAD, `.github/workflows/version.yml` applies Conventional Commits semantics to commits since the latest release tag:

- `fix:` / `perf:` → patch;
- `feat:` → minor;
- `type!:` or `BREAKING CHANGE:` → major;
- `chore:`, `docs:`, `test:`, `ci:` and other non-release commit types do not create a version by themselves.

A release-worthy change creates an annotated `vMAJOR.MINOR.PATCH` tag and a GitHub Release with generated notes, `netdoctor-linux-amd64`, and `SHA256SUMS`. The workflow refuses stale CI runs, so it never tags an older commit after `main` has moved forward.

## Output language

Netdoctor supports two human-readable output languages through the global `--lang` flag:

```bash
./netdoctor --lang en diagnose -i wlo1 --probe-manifest ./configs/default-probes.json
./netdoctor --lang ru diagnose -i wlo1 --probe-manifest ./configs/default-probes.json

# Persistent global flags may also follow the subcommand:
./netdoctor diagnose --lang ru -i wlo1 --probe-manifest ./configs/default-probes.json
./netdoctor --lang ru selftest -i wlo1 --probe-manifest ./configs/default-probes.json
./netdoctor --lang ru --help
```

The default is `en`. Supported values are only `en` and `ru` (English/Russian aliases such as `english`, `russian`, and `русский` are accepted by the parser). The selected language applies to human-readable reports, self-test output, semantic comparison, PCAP forensics, version text, diagnostics, and help. Technical protocol/status identifiers remain stable.

`--json` is deliberately language-independent: JSON keys, enum/status values, and narrative fields remain in canonical English even when `--lang ru` is supplied. This preserves scripts, stored baselines, `compare`, and schema compatibility.

## Usage

Start with `selftest`. Ordinary diagnosis does not require elevated privileges on systems where the requested socket options are permitted. Packet capture via `--pcap-out` specifically requires `CAP_NET_RAW` or equivalent privileges.

```bash
./netdoctor selftest -i wlo1 --probe-manifest ./configs/default-probes.json --timeout 10s
```

```bash
./netdoctor diagnose -i wlo1 --verbose
```

Only if you have independently verified a host-specific mark that bypasses local interception:

```bash
./netdoctor diagnose -i wlo1 --socket-mark 0x2023 --verbose
```

JSON output:

```bash
./netdoctor diagnose -i wlo1 --json
```

Use an explicit probe manifest:

```bash
./netdoctor diagnose -i wlo1 \
  --probe-manifest ./configs/default-probes.json \
  --verbose
```

The labels `suspected` and `control` in a manifest are experimental groups. They are not ground truth. For serious measurements, choose stable endpoints, include multiple independent controls, and repeat from a second network path.

## Probe manifest

`configs/default-probes.json` contains:

- `sni_targets`: destination IPs used for same-destination SNI comparison;
- `reachability_targets`: IPs used for raw ICMP/TCP reachability observations;
- `direct_targets`: real domains, divided into `suspected: true/false` differential groups; `family` labels independent service/CDN ownership groups and is required so DNS-sink inference cannot be triggered by several domains from one provider; set `resolve: false` to freeze the probe to `fallback_ip` and avoid system-DNS path ambiguity;
- `control_snis`: expected control SNI names;
- `suspected_snis`: SNI names being tested;
- `dns_controls`: DNS servers used for valid UDP/53 vs TCP/53 comparison;
- `tls_port`, `http_port`, `dns_port`: active-probe ports (defaults 443/80/53). Non-standard values are primarily useful for deterministic lab/integration tests.

A custom manifest must contain at least two SNI target IPs, two direct controls, two suspected direct targets, a non-empty `family` on every direct target, at least two control SNIs, two suspected SNIs, and two DNS controls.

## Important limitations

- The DNS-integrity controls use Cloudflare `cloudflare-dns.com` via fixed `1.1.1.1` and Google `dns.google` via fixed `8.8.8.8`, both with normal TLS certificate validation. Strong DNS-interference inference requires both HTTPS controls to succeed; a failed control suppresses that inference.
- `SO_BINDTODEVICE` constrains the socket egress interface but does not prove that every local nftables/TPROXY/policy-routing interception rule was bypassed. Netdoctor reports this limitation when such rules are present.
- Public services and CDN addresses change. A failure can be endpoint-specific, regional, temporary, or routing-related. Repetition and controls reduce but do not eliminate ambiguity.
- QUIC filtering is inferred only from configured protocol-valid HTTP/3 controls with stable same-endpoint HTTPS/TCP baselines. WireGuard is not probed unless authenticated responder controls and a diagnostic client key are explicitly configured.
- Optional `--pcap-out capture.pcap` uses native Linux `AF_PACKET` capture and writes only netdoctor-relevant ICMP plus configured TLS/HTTP/DNS TCP traffic and configured DNS/QUIC/WireGuard UDP ports. It requires `CAP_NET_RAW` or equivalent privileges but does not require tcpdump. Netdoctor currently does not attribute a TCP RST to a middlebox. Packet capture with sequence/acknowledgement, TTL, timing, and endpoint baselines is required for that level of attribution.
- `interface_observed` is promoted only when captured packets are uniquely correlated to runtime probe metadata; merely seeing traffic on diagnostic ports is insufficient.
- `differential_signal_observed` means at least one conservative differential inference fired; it does **not** mean a DPI/TSPU device was identified. Direct probe failures use `end_to_end_failed` / `failure_interpretation`, not a generic `blocked` label.
- `evidence_score` (legacy JSON field name) values are rule-ranking values, **not probabilities**.


Offline packet-level analysis:

```bash
./netdoctor pcap capture.pcap
./netdoctor pcap capture.pcap --json
./netdoctor pcap capture.pcap --diagnosis result.json  # restore runtime probe-flow correlation
```

The PCAP analyzer extracts observed TCP RST packets, same-flow endpoint TTL baselines, timing, and simple SEQ/ACK consistency. During `diagnose --pcap-out`, successful diagnostic TCP and UDP sockets are registered with a probe ID and runtime tuple. TCP RST correlation requires a unique exact 4-tuple + time-window match. TCP dials that fail before a `net.Conn` exists are stored separately as intents and can receive only weaker `unique_remote_intent_syn_time` correlation when the PCAP contains a prior SYN for that exact connection and one remote-endpoint/time intent matches. Weaker intent matches never raise `raw_reset_observed`.

For UDP, only uniquely matched runtime flows are retained as `udp_probe_events`; packet payload bytes are used transiently for protocol hints and are never serialized to JSON. Current hints distinguish protocol-valid DNS datagrams, QUIC Initial/long-header/other packets, and authenticated WireGuard handshake/cookie/transport message types. An absent UDP response is still **not** a packet-level censorship inference: the active DNS/QUIC/WireGuard differential controls remain responsible for interpretation.

`netdoctor pcap capture.pcap --diagnosis result.json` can restore the same conservative correlation offline from runtime metadata embedded in the diagnosis JSON. Correlation identifies which netdoctor probe owned the traffic, not who generated a RST or dropped a datagram. TCP reset origin therefore remains `unattributed`.

## Automatic changes

Netdoctor v0.2 does not expose automatic route/firewall fixes. Diagnostics provide `NEXT CHECKS / MITIGATIONS`, but applying network changes remains an explicit operator action. This avoids topology-specific or destructive remediation based on heuristic diagnosis.


### Authenticated WireGuard controls

WireGuard does not answer an unauthenticated or unknown initiator. Netdoctor therefore only probes WireGuard when the probe manifest contains at least two independent `wireguard_controls` and `--wireguard-private-key-file` is supplied. The private-key file contains a normal WireGuard base64 private key and must be mode `0600` (or stricter); key material is never included in JSON output or logs.

Each control contains `name`, literal IPv4 `endpoint` (`IP:port`), `server_public_key`, `baseline_tls_name`, and optional `baseline_tcp_port` (default `443`). The corresponding diagnostic client public key must already be configured as a peer on each responder. Netdoctor requires the same-IP HTTPS/TCP baseline to succeed 3/3, then performs three fresh authenticated Noise IK handshakes.

A successful handshake is strong evidence that WireGuard is reachable. Repeated no-response on multiple controls is reported only as **WireGuard Handshake Differential**: responder outage/misconfiguration still has to be excluded with server-side health data before attributing the result to filtering or censorship.

### IPv6 scope

Host/interface/routing inspection is dual-stack and IPv6-only interfaces are recognized. The active censorship probe manifest is currently IPv4-only; when `--interface` points to an IPv6-only interface, netdoctor skips IPv4 DPI probes and reports that limitation instead of treating local IPv4 failures as censorship.


### Compare two measurements

`netdoctor compare BEFORE.json AFTER.json` compares two `diagnose --json` outputs semantically instead of producing a raw JSON diff. It tracks measurement grade/path evidence, inferred filtering signals, DNS sink/scope, routing/VPN context, and per-domain direct/DNS/QUIC/WireGuard outcomes. Use `--changed-only` to hide stable fields or `--json` for machine-readable comparison output.

Example:

```bash
netdoctor diagnose -i wlo1 --probe-manifest ./configs/default-probes.json --json > before.json
# change one controlled condition, then repeat the exact same measurement
netdoctor diagnose -i wlo1 --probe-manifest ./configs/default-probes.json --json > after.json
netdoctor compare before.json after.json --changed-only
```

The compare command does not decide which run is "better"; it exposes what measurement conditions and observations changed.


### Measurement prerequisite self-test

Run `netdoctor selftest` before an A/B experiment to validate the requested measurement setup without making censorship inferences:

```bash
netdoctor selftest -i wlo1 --probe-manifest ./configs/default-probes.json
```

It checks interface/address-family availability, manifest structure, actual `SO_BINDTODEVICE`/requested `SO_MARK` socket creation, the selected resolver path, local policy-routing/REDIRECT/TPROXY context, AF_PACKET capability, QUIC control configuration, and authenticated WireGuard prerequisites. `WARN` means the measurement can run with a documented limitation; `ERROR` means a requested prerequisite is unusable.

DNS integrity controls use RFC 8484 POST with `application/dns-message` for both Cloudflare (`cloudflare-dns.com/dns-query`) and Google (`dns.google/dns-query`), rather than provider-specific JSON schemas. The HTTPS connections still use fixed resolver IPs plus normal TLS SNI/certificate validation through the selected egress socket policy.

The probe manifest supports `max_concurrency` (default `8`, allowed `1..32`). Netdoctor limits simultaneously active probe groups so the measurement itself does not create connection-burst timeouts that could be misclassified as network interference.

`diagnose --json` emits top-level `schema_version: "2"`. `compare` treats files without this field as legacy schema 1 and reports the schema transition explicitly.
