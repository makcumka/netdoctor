#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Build protocol test helpers before entering the network namespace. A network-isolated
# namespace must never need to download a Go toolchain or modules just to start fixtures.
if [[ ${NETDOCTOR_IN_NETNS:-0} != 1 ]]; then
  command -v unshare >/dev/null || { echo "integration-netns.sh requires unshare" >&2; exit 1; }
  HELPER_DIR=${NETDOCTOR_HELPER_DIR:-}
  if [[ -z $HELPER_DIR ]]; then
    command -v go >/dev/null || { echo "integration-netns.sh requires go to build test helpers" >&2; exit 1; }
    HELPER_DIR=$(mktemp -d)
    trap 'rm -rf "$HELPER_DIR"' EXIT
    (cd "$ROOT_DIR" && go build -o "$HELPER_DIR/h3server" ./internal/testsupport/h3server)
    (cd "$ROOT_DIR" && go build -o "$HELPER_DIR/wgfixture" ./internal/testsupport/wgfixture)
  fi
  [[ -x "$HELPER_DIR/h3server" && -x "$HELPER_DIR/wgfixture" ]] || { echo "prebuilt integration helpers are missing in $HELPER_DIR" >&2; exit 1; }
  if [[ ${EUID} -eq 0 ]]; then
    exec unshare -n env NETDOCTOR_IN_NETNS=1 NETDOCTOR_HELPER_DIR="$HELPER_DIR" bash "$0" "$@"
  fi
  exec unshare -Urn env NETDOCTOR_IN_NETNS=1 NETDOCTOR_HELPER_DIR="$HELPER_DIR" bash "$0" "$@"
fi

for cmd in ip python3 openssl; do
  command -v "$cmd" >/dev/null || { echo "missing dependency: $cmd" >&2; exit 1; }
done

HELPER_DIR=${NETDOCTOR_HELPER_DIR:?missing prebuilt integration helper directory}
[[ -x "$HELPER_DIR/h3server" && -x "$HELPER_DIR/wgfixture" ]] || { echo "prebuilt integration helpers are missing" >&2; exit 1; }

BIN="$ROOT_DIR/netdoctor"
[[ -x "$BIN" ]] || { echo "build $BIN first (make build)" >&2; exit 1; }

TMP=$(mktemp -d)
SERVER_PID=""
H3_PID=""
WG1_PID=""
WG2_PID=""
cleanup() {
  set +e
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null
  [[ -n "$H3_PID" ]] && kill "$H3_PID" 2>/dev/null
  [[ -n "$WG1_PID" ]] && kill "$WG1_PID" 2>/dev/null
  [[ -n "$WG2_PID" ]] && kill "$WG2_PID" 2>/dev/null
  rm -rf "$TMP" "$HELPER_DIR"
}
trap cleanup EXIT

# One isolated network namespace is enough for a deterministic transport/TLS differential.
# Multiple local /32 addresses represent independent test destinations; nothing escapes this netns.
ip link set lo up
for ipaddr in 10.203.0.2 10.203.0.3 10.203.0.4 10.203.0.5 10.203.0.6 10.203.0.7 10.203.0.8 10.203.0.9 10.203.0.10 10.203.0.11 10.203.0.12 10.203.0.13 10.203.0.14; do
  ip addr add "$ipaddr"/32 dev lo
 done

cat > "$TMP/openssl.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
req_extensions = req_ext
[dn]
CN = control1.test
[req_ext]
subjectAltName = @alt_names
[alt_names]
DNS.1 = control1.test
DNS.2 = control2.test
DNS.3 = suspected1.test
DNS.4 = suspected2.test
DNS.5 = suspected3.test
DNS.6 = quic1.test
DNS.7 = quic2.test
DNS.8 = wg1.test
DNS.9 = wg2.test
CNF

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMP/ca.key" -out "$TMP/ca.crt" -subj '/CN=Netdoctor Integration CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$TMP/server.key" -out "$TMP/server.csr" \
  -config "$TMP/openssl.cnf" >/dev/null 2>&1
openssl x509 -req -in "$TMP/server.csr" -CA "$TMP/ca.crt" -CAkey "$TMP/ca.key" -CAcreateserial \
  -days 1 -out "$TMP/server.crt" -extfile "$TMP/openssl.cnf" -extensions req_ext >/dev/null 2>&1

cat > "$TMP/server.py" <<'PY'
import socket, ssl, struct, threading, time, sys

CERT, KEY = sys.argv[1], sys.argv[2]
SUSPECTED = {"suspected1.test", "suspected2.test", "suspected3.test"}

def make_ctx(filtered, block_control2=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    if filtered or block_control2:
        def cb(sock, server_name, _ctx):
            if (filtered and server_name in SUSPECTED) or (block_control2 and server_name == "control2.test"):
                time.sleep(4.0)  # client TLS deadline is shorter: reproducible TLS-stage timeout
        ctx.set_servername_callback(cb)
    return ctx

def serve_tls(ip, filtered, block_control2=False):
    ctx = make_ctx(filtered, block_control2)
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ip, 443)); ls.listen(128)
    def handle(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as s:
                s.settimeout(2)
                try: s.recv(4096)
                except Exception: pass
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        except Exception:
            try: c.close()
            except Exception: pass
    while True:
        c, _ = ls.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def dns_response(q):
    if len(q) < 12: return b""
    return q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x00\x00\x00\x00\x00" + q[12:]

def serve_dns_udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, 53))
    while True:
        q, addr = s.recvfrom(2048); r = dns_response(q)
        if r: s.sendto(r, addr)

def serve_dns_tcp(ip):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip,53)); s.listen(32)
    while True:
        c,_=s.accept()
        try:
            hdr=c.recv(2)
            if len(hdr)!=2: c.close(); continue
            n=struct.unpack('!H',hdr)[0]; q=b''
            while len(q)<n:
                part=c.recv(n-len(q))
                if not part: break
                q+=part
            r=dns_response(q); c.sendall(struct.pack('!H',len(r))+r)
        finally: c.close()

threads=[]
# 10.203.0.2 simulates a destination-context TLS filter; alternate destinations accept all SNI.
for ip, filtered, block_control2 in [("10.203.0.2", True, False), ("10.203.0.3", False, False), ("10.203.0.4", False, False), ("10.203.0.7", True, False), ("10.203.0.10", True, True)]:
    threads.append(threading.Thread(target=serve_tls,args=(ip,filtered,block_control2),daemon=True))
for ip in ["10.203.0.5","10.203.0.6"]:
    threads.append(threading.Thread(target=serve_dns_udp,args=(ip,),daemon=True))
    threads.append(threading.Thread(target=serve_dns_tcp,args=(ip,),daemon=True))
# TCP-only DNS controls for the positive UDP/53 differential scenario.
for ip in ["10.203.0.8","10.203.0.9"]:
    threads.append(threading.Thread(target=serve_dns_tcp,args=(ip,),daemon=True))
for t in threads: t.start()
while True: time.sleep(60)
PY

"$HELPER_DIR/wgfixture" gen "$TMP/wgkeys"
WG1PUB=$(tr -d '\r\n' < "$TMP/wgkeys/server1.pub")
WG2PUB=$(tr -d '\r\n' < "$TMP/wgkeys/server2.pub")

cat > "$TMP/manifest.json" <<JSON
{
  "sni_targets": [
    {"ip":"10.203.0.3","name":"Alt-A"},
    {"ip":"10.203.0.4","name":"Alt-B"}
  ],
  "reachability_targets": [
    {"ip":"10.203.0.2","name":"Filtered-TLS"},
    {"ip":"10.203.0.3","name":"Alt-A"}
  ],
  "direct_targets": [
    {"domain":"suspected1.test","family":"suspected-a","fallback_ip":"10.203.0.2","resolve":false,"suspected":true},
    {"domain":"suspected2.test","family":"suspected-b","fallback_ip":"10.203.0.2","resolve":false,"suspected":true},
    {"domain":"suspected3.test","family":"suspected-c","fallback_ip":"10.203.0.2","resolve":false,"suspected":true},
    {"domain":"control1.test","family":"control-a","fallback_ip":"10.203.0.2","resolve":false,"suspected":false},
    {"domain":"control2.test","family":"control-b","fallback_ip":"10.203.0.2","resolve":false,"suspected":false}
  ],
  "control_snis": ["control1.test","control2.test"],
  "suspected_snis": ["suspected1.test","suspected2.test","suspected3.test"],
  "dns_controls": [
    {"ip":"10.203.0.5","name":"DNS-A"},
    {"ip":"10.203.0.6","name":"DNS-B"}
  ],
  "quic_controls": [
    {"domain":"quic1.test","fallback_ip":"10.203.0.11","resolve":false,"port":443},
    {"domain":"quic2.test","fallback_ip":"10.203.0.12","resolve":false,"port":443}
  ],
  "wireguard_controls": [
    {"name":"WG-A","endpoint":"10.203.0.13:51820","server_public_key":"${WG1PUB}","baseline_tls_name":"wg1.test","baseline_tcp_port":443},
    {"name":"WG-B","endpoint":"10.203.0.14:51821","server_public_key":"${WG2PUB}","baseline_tls_name":"wg2.test","baseline_tcp_port":443}
  ]
}
JSON

python3 "$TMP/server.py" "$TMP/server.crt" "$TMP/server.key" &
SERVER_PID=$!
"$HELPER_DIR/h3server" "$TMP/server.crt" "$TMP/server.key" 443 10.203.0.11 10.203.0.12 10.203.0.13 10.203.0.14 &
H3_PID=$!
"$HELPER_DIR/wgfixture" serve "$TMP/wgkeys/server1.key" "$TMP/wgkeys/client.pub" netdoctor-wg1 51820 &
WG1_PID=$!
"$HELPER_DIR/wgfixture" serve "$TMP/wgkeys/server2.key" "$TMP/wgkeys/client.pub" netdoctor-wg2 51821 &
WG2_PID=$!
sleep 0.5

SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose \
  -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest.json" --pcap-out "$TMP/capture.pcap" --json --timeout 30s > "$TMP/result.json"

python3 - "$TMP/result.json" <<'PY'
import json, sys
p=json.load(open(sys.argv[1]))
d=p['state']['dpi']
assert d['contextual_tls_interference'] is True, d
assert d['sni_blocking'] is False, d
assert d['l4_udp_restricted'] is False, d
assert d['dns_answer_interference'] is False, d
assert d['quic_probe_reliable'] is True, d
assert d['quic_restricted'] is False, d
assert all(q.get('tcp_https_ok') and q.get('http3_ok') and q.get('status') == 'OK' for q in d.get('quic_probes', [])), d.get('quic_probes')
assert d['wireguard_probe_reliable'] is True, d
assert d['wireguard_handshake_impairment'] is False, d
assert len(d.get('wireguard_probes', [])) == 2, d.get('wireguard_probes')
assert all(w.get('baseline_ok') and w.get('handshake_ok') and w.get('status') == 'OK' for w in d.get('wireguard_probes', [])), d.get('wireguard_probes')
assert d.get('pcap_analysis', {}).get('packets_parsed', 0) > 0, d.get('pcap_analysis')
assert len(d.get('pcap_analysis', {}).get('probe_flows', [])) > 0, d.get('pcap_analysis')
assert len(d.get('pcap_analysis', {}).get('probe_intents', [])) > 0, d.get('pcap_analysis')
assert d.get('pcap_analysis', {}).get('exact_correlations', 0) > 0, d.get('pcap_analysis')
assert d.get('pcap_analysis', {}).get('intent_correlations', 0) > 0, d.get('pcap_analysis')
assert d.get('pcap_analysis', {}).get('ipv4_udp_packets', 0) > 0, d.get('pcap_analysis')
assert d.get('pcap_analysis', {}).get('correlated_udp_packets', 0) > 0, d.get('pcap_analysis')
assert d.get('egress_capture_observed') is True, d
assert d.get('path_verification') == 'interface_observed', d
udp_events=d.get('pcap_analysis', {}).get('udp_probe_events', [])
assert any(e.get('probe_kind') == 'dns_udp' and e.get('protocol_hint') == 'dns_datagram' for e in udp_events), udp_events
assert any(e.get('probe_kind') == 'quic' and e.get('direction') == 'outbound' and e.get('protocol_hint') == 'quic_initial' for e in udp_events), udp_events
assert any(e.get('probe_kind') == 'quic' and e.get('direction') == 'inbound' and e.get('protocol_hint', '').startswith('quic_') for e in udp_events), udp_events
wg_out=[e for e in udp_events if e.get('probe_kind') == 'wireguard' and e.get('direction') == 'outbound' and e.get('protocol_hint') == 'wireguard_handshake_initiation']
wg_in=[e for e in udp_events if e.get('probe_kind') == 'wireguard' and e.get('direction') == 'inbound' and e.get('protocol_hint') == 'wireguard_handshake_response']
assert len(wg_out) >= 6, wg_out
assert len(wg_in) >= 6, wg_in
rst_events=d.get('pcap_analysis', {}).get('reset_events', [])
assert all(e.get('attribution') == 'unattributed' for e in rst_events), rst_events
exact_tls=[e for e in rst_events if e.get('src_port') == 443 and e.get('flow_match') == 'exact_4tuple_time']
if d.get('raw_reset_observed'):
    assert d.get('raw_reset_server_port') == 443, d
    assert d.get('raw_reset_count') == len(exact_tls), (d.get('raw_reset_count'), exact_tls)
else:
    assert len(exact_tls) == 0, exact_tls
print('isolated-netns integration: PASS')
print('  contextual_tls_interference =', d['contextual_tls_interference'])
print('  sni_blocking                =', d['sni_blocking'])
print('  udp53_restricted            =', d['l4_udp_restricted'])
print('  dns_answer_interference     =', d['dns_answer_interference'])
print('  quic_reliable/restricted    =', d['quic_probe_reliable'], d['quic_restricted'])
print('  wireguard reliable/status   =', d['wireguard_probe_reliable'], [w['status'] for w in d.get('wireguard_probes', [])])
print('  wireguard pcap init/resp    =', len(wg_out), len(wg_in))
print('  pcap_packets_parsed         =', d['pcap_analysis']['packets_parsed'])
print('  pcap_rst_count              =', d['pcap_analysis']['reset_count'])
print('  pcap_exact_tls_rst          =', len(exact_tls), '(all unattributed)')
print('  pcap_probe_flows            =', len(d['pcap_analysis'].get('probe_flows', [])))
print('  pcap_probe_intents          =', len(d['pcap_analysis'].get('probe_intents', [])))
print('  pcap_correlated_resets      =', d['pcap_analysis'].get('correlated_resets', 0))
print('    exact                     =', d['pcap_analysis'].get('exact_correlations', 0))
print('    intent                    =', d['pcap_analysis'].get('intent_correlations', 0))
print('  pcap_ipv4_udp              =', d['pcap_analysis'].get('ipv4_udp_packets', 0))
print('  pcap_correlated_udp        =', d['pcap_analysis'].get('correlated_udp_packets', 0))
PY


# Positive UDP/53 differential: TCP/53 responders are healthy, UDP/53 is intentionally absent.
python3 - "$TMP/manifest.json" "$TMP/manifest-udp.json" <<'PYUDP'
import json, sys
p=json.load(open(sys.argv[1]))
p['dns_controls']=[{'ip':'10.203.0.8','name':'DNS-TCP-Only-A'},{'ip':'10.203.0.9','name':'DNS-TCP-Only-B'}]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYUDP
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-udp.json" --json --timeout 30s > "$TMP/result-udp.json"
python3 - "$TMP/result-udp.json" <<'PYUDPASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['udp_probe_reliable'] is True, d
assert d['l4_udp_restricted'] is True, d
print('isolated-netns UDP/53 positive: PASS')
print('  udp53_restricted            =', d['l4_udp_restricted'])
PYUDPASSERT

# Positive SNI differential: two independent destination IPs delay suspected SNI while controls succeed.
python3 - "$TMP/manifest.json" "$TMP/manifest-sni.json" <<'PYSNI'
import json, sys
p=json.load(open(sys.argv[1]))
p['sni_targets']=[{'ip':'10.203.0.2','name':'Filtered-SNI-A'},{'ip':'10.203.0.7','name':'Filtered-SNI-B'}]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYSNI
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-sni.json" --json --timeout 30s > "$TMP/result-sni.json"
python3 - "$TMP/result-sni.json" <<'PYSNIASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['sni_control_passed'] is True, d
assert d['sni_blocking'] is True, d
print('isolated-netns SNI positive: PASS')
print('  sni_blocking                =', d['sni_blocking'])
PYSNIASSERT

# Positive selective pre-TLS reachability differential. Unrouted destinations model a routing blackhole;
# this validates the detector threshold, not censorship attribution.
python3 - "$TMP/manifest.json" "$TMP/manifest-l3.json" <<'PYL3'
import json, sys
p=json.load(open(sys.argv[1]))
p['direct_targets']=[
 {'domain':'suspected1.test','family':'suspected-a','fallback_ip':'10.254.0.1','resolve':False,'suspected':True},
 {'domain':'suspected2.test','family':'suspected-b','fallback_ip':'10.254.0.2','resolve':False,'suspected':True},
 {'domain':'suspected3.test','family':'suspected-c','fallback_ip':'10.254.0.3','resolve':False,'suspected':True},
 {'domain':'control1.test','family':'control-a','fallback_ip':'10.203.0.3','resolve':False,'suspected':False},
 {'domain':'control2.test','family':'control-b','fallback_ip':'10.203.0.4','resolve':False,'suspected':False},
]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYL3
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-l3.json" --json --timeout 30s > "$TMP/result-l3.json"
python3 - "$TMP/result-l3.json" <<'PYL3ASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['selective_ip_filtering'] is True, d
assert d['sni_blocking'] is False, d
print('isolated-netns selective reachability positive: PASS')
print('  selective_ip_filtering      =', d['selective_ip_filtering'])
PYL3ASSERT

# Near-miss UDP/53: only one UDP control is unavailable. This must not be generalized
# into blanket UDP/53 impairment when another protocol-valid UDP control succeeds.
python3 - "$TMP/manifest.json" "$TMP/manifest-udp-nearmiss.json" <<'PYUDPNEAR'
import json, sys
p=json.load(open(sys.argv[1]))
p['dns_controls']=[{'ip':'10.203.0.5','name':'DNS-Healthy'},{'ip':'10.203.0.8','name':'DNS-TCP-Only'}]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYUDPNEAR
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-udp-nearmiss.json" --json --timeout 30s > "$TMP/result-udp-nearmiss.json"
python3 - "$TMP/result-udp-nearmiss.json" <<'PYUDPNEARASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['udp_probe_reliable'] is True, d
assert d['l4_udp_restricted'] is False, d
print('isolated-netns UDP/53 near-miss negative: PASS')
PYUDPNEARASSERT

# Near-miss SNI: suspected SNI is reproducibly delayed on two destinations, but one of the
# two control SNIs also fails on the second destination. Strong inference requires two controls per target.
python3 - "$TMP/manifest-sni.json" "$TMP/manifest-sni-nearmiss.json" <<'PYSNINEAR'
import json, sys
p=json.load(open(sys.argv[1]))
p['sni_targets']=[{'ip':'10.203.0.2','name':'SNI-Near-A'},{'ip':'10.203.0.10','name':'SNI-Near-B'}]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYSNINEAR
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-sni-nearmiss.json" --json --timeout 30s > "$TMP/result-sni-nearmiss.json"
python3 - "$TMP/result-sni-nearmiss.json" <<'PYSNINEARASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['sni_blocking'] is False, d
print('isolated-netns SNI near-miss negative: PASS')
PYSNINEARASSERT

# Near-miss selective reachability: multiple suspected services fail, but all point at the
# same destination IP. Distinct service labels alone must not manufacture IP/prefix filtering.
python3 - "$TMP/manifest.json" "$TMP/manifest-l3-nearmiss.json" <<'PYL3NEAR'
import json, sys
p=json.load(open(sys.argv[1]))
p['direct_targets']=[
 {'domain':'suspected1.test','family':'suspected-a','fallback_ip':'10.254.0.1','resolve':False,'suspected':True},
 {'domain':'suspected2.test','family':'suspected-b','fallback_ip':'10.254.0.1','resolve':False,'suspected':True},
 {'domain':'suspected3.test','family':'suspected-c','fallback_ip':'10.254.0.1','resolve':False,'suspected':True},
 {'domain':'control1.test','family':'control-a','fallback_ip':'10.203.0.3','resolve':False,'suspected':False},
 {'domain':'control2.test','family':'control-b','fallback_ip':'10.203.0.4','resolve':False,'suspected':False},
]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYL3NEAR
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-l3-nearmiss.json" --json --timeout 30s > "$TMP/result-l3-nearmiss.json"
python3 - "$TMP/result-l3-nearmiss.json" <<'PYL3NEARASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['selective_ip_filtering'] is False, d
print('isolated-netns selective reachability near-miss negative: PASS')
PYL3NEARASSERT

# Near-miss contextual TLS: only two independent suspected service families fail at TLS.
# The inference threshold requires at least three families plus independent controls.
python3 - "$TMP/manifest.json" "$TMP/manifest-context-nearmiss.json" <<'PYCTXNEAR'
import json, sys
p=json.load(open(sys.argv[1]))
p['direct_targets']=[
 {'domain':'suspected1.test','family':'suspected-a','fallback_ip':'10.203.0.2','resolve':False,'suspected':True},
 {'domain':'suspected2.test','family':'suspected-b','fallback_ip':'10.203.0.2','resolve':False,'suspected':True},
 {'domain':'control1.test','family':'control-a','fallback_ip':'10.203.0.2','resolve':False,'suspected':False},
 {'domain':'control2.test','family':'control-b','fallback_ip':'10.203.0.2','resolve':False,'suspected':False},
]
json.dump(p, open(sys.argv[2],'w'), indent=2)
PYCTXNEAR
SSL_CERT_FILE="$TMP/ca.crt" "$BIN" diagnose -i lo --wireguard-private-key-file "$TMP/wgkeys/client.key" --probe-manifest "$TMP/manifest-context-nearmiss.json" --json --timeout 30s > "$TMP/result-context-nearmiss.json"
python3 - "$TMP/result-context-nearmiss.json" <<'PYCTXNEARASSERT'
import json, sys
p=json.load(open(sys.argv[1])); d=p['state']['dpi']
assert d['contextual_tls_interference'] is False, d
print('isolated-netns contextual TLS near-miss negative: PASS')
PYCTXNEARASSERT
