# Architecture Decisions, Tradeoffs & Known Limitations

## 1. Hierarchical Block Parsing vs. Flat File Regex
- **Decision:** `parseConfigBlocks()` parses Cisco IOS-XE / ArubaOS-CX text into `globalLines` and indented/delimited `interface`, `line vty`, `router`, and `vlan` blocks while stripping `!` and `#` comments.
- **Why:** Flat regex checks over an entire running-config cause false positives (e.g., flagging `! transport input telnet` inside a comment, or flagging missing BPDU Guard on a `switchport mode trunk` uplink or a `shutdown` port).
- **Known Limitation:** This is an offline configuration snapshot parser. It does **not** establish live SSH/NETCONF sessions or validate dynamic operational state (`show interfaces status`, live ARP tables, or STP root election).

## 2. Deterministic Sanitization Before AI Inference
- **Decision:** `sanitizeNetworkLog()` masks IPv4, MAC, SNMP community strings, and inline `secret`/`password` tokens locally prior to RCA synthesis.
- **Tradeoff:** Regex-based redaction can occasionally over-redact non-sensitive dotted quads (e.g., software version numbers resembling `x.x.x.x`), which is intentionally preferred over under-redacting RFC 1918 management IPs.

## 3. Fail-Closed Human Approval Gate
- **Decision:** `synthesizeRcaPayload()` sets `requiresHumanApproval = true` for `P1`/`P2` incidents.
- **Why:** Automated telemetry correlation must accelerate operator triage, never push unreviewed switch changes.
