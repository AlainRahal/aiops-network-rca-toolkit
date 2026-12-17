# Architecture — aiops-network-rca-toolkit

## System Overview
Deterministic pre-processing and validation layer designed to sit strictly **upstream** of any AI/LLM reasoning agent in network operations.

## Trust Boundaries & Safety Guarantees
1. **Sanitization Boundary (`sanitizeNetworkLog`):** Scrubs IPv4 addresses, MAC addresses, SNMP community strings, and inline credential patterns *before* log content reaches any external or local model.
2. **Deterministic Signal Synthesis (`synthesizeRcaPayload`):** Computes repeatable incident severity (`P1`/`P2`/`P3`) and maps L1/L2/L3 symptoms into strict JSON schemas (`requiresHumanApproval: true`).
3. **Configuration Hardening Gate (`auditDeviceConfig`):** Flags cleartext management planes (Telnet/HTTP), default SNMPv1/v2c strings, missing SSHv2, missing BPDU Guard, and unencrypted secrets.
4. **Pre-Cutover Verification (`validateCutoverChecklist`):** Blocks deployment readiness unless 10/10 L1/L2/L3 checks and rollback triggers are confirmed.
