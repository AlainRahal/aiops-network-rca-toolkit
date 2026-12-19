# aiops-network-rca-toolkit

**Syslog Sanitizer, Hierarchical Cisco/Aruba Config Parser, v2.0 RCA Synthesizer & 10-Point Cutover Gate** — By **[Alain Rahal](https://alainrahal.github.io/)**

[Engineering Portfolio](https://alainrahal.github.io/projects/) · [ITIL v4 Runbooks](https://alainrahal.github.io/runbooks/) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)

---

## Overview

Pasting raw switch logs into an AI tool leaks internal IP addressing, SNMP community strings, and credentials—and flat regex security checks produce false positives on comments, shutdown ports, and trunk uplinks.

**`aiops-network-rca-toolkit`** solves both problems with zero external dependencies: it redacts sensitive tokens **locally** before analysis, parses **Cisco IOS-XE / ArubaOS-CX** configurations into hierarchical `global`, `interface`, `line vty`, and `router` blocks, scores cutover readiness across 10 mandatory gates, and enforces human approval on `P1`/`P2` incidents.

---

## Measured Behavior

| Check | Result |
|---|---|
| Automated unit test suite (`node --test`) | **6 / 6 passing** (`CI Run #5`) |
| External runtime dependencies | **0** (Node.js standard library only) |
| Config parser mode | Hierarchical block parser (`parseConfigBlocks`), strips `!`/`#` comments |
| Tradeoffs & limitations | [DECISIONS.md](DECISIONS.md) |

---

## Capabilities

| Function | Behavior & Verification |
|---|---|
| `sanitizeNetworkLog()` | Masks IPv4 addresses, MACs, SNMP communities, and inline `secret`/`password` tokens locally |
| `synthesizeRcaPayload()` | Extracts STP topology changes, LACP suspensions, and link flaps into v2.0 JSON with `P1`–`P3` priority & approval gate |
| `validateCutoverChecklist()` | Requires **10 / 10** operational verification gates before approving cutover readiness |
| `parseConfigBlocks()` & `auditDeviceConfig()` | Evaluates `interface` and `line vty` blocks individually—eliminating false positives on comments, `shutdown` ports, and `switchport mode trunk` uplinks |

---

## Design Boundaries
- **Offline Snapshot Parser:** Does not establish live SSH/NETCONF sessions or read live ARP/STP state. See [DECISIONS.md](DECISIONS.md).

## Quick Start

```bash
npm test
node src/cli.js
```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
