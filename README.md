# Netdoctor 🩺

Production-ready CLI utility for network diagnostics on Linux. Identifies root causes and suggests fixes for common networking issues.

## Features
- **Intelligent Diagnostics**: Rule-based engine to find real issues beyond simple "internet is down".
- **VPN Deep Dive**: Detects Split-Tunnel vs Full-Tunnel, routing loops, and broken tunnels.
- **Firewall Awareness**: Scans `iptables` for blocking rules, `REDIRECT`, and `TPROXY`.
- **Auto-Fix Mode**: Can automatically fix missing routes, restart interfaces, or flush blocking rules (with confirmation).
- **Dry-Run Friendly**: Always shows what it will do before doing it.

## Installation
```bash
git clone https://github.com/maxim/netdoctor.git
cd netdoctor
make build
sudo mv netdoctor /usr/local/bin/
```

## Usage
### Run Diagnostics
Basic scan with a summary of the root cause:
```bash
sudo netdoctor diagnose
```

Verbose scan with detailed interface and routing info:
```bash
sudo netdoctor diagnose --verbose
```

### Auto-Fix Issues
Check for issues and prompt for fixes:
```bash
# Preview fixes (dry-run enabled by default)
sudo netdoctor diagnose --fix

# Apply fixes with confirmation
sudo netdoctor diagnose --fix --dry-run=false
```

### Export to JSON
Integrate with other tools or monitoring systems:
```bash
sudo netdoctor diagnose --json
```

## Development
- `make build`: Build binary with version info.
- `make test`: Run unit tests.
- `make lint`: Run golangci-lint.

## Configuration
Netdoctor uses standard Linux tools under the hood:
- `ip route` / `ip addr`
- `iptables` (filter, nat, mangle)
- `ping`
- `/etc/resolv.conf`
