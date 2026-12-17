# aiops-network-rca-toolkit

Zero-dependency AIOps & NetDevOps reliability toolkit engineered by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Capabilities
- **`sanitizeNetworkLog`**: Redacts IPv4 addresses, MAC addresses, SNMP community strings, and inline credential secrets before any AI/LLM ingestion.
- **`synthesizeRcaPayload`**: Classifies L1/L2/L3 syslog symptoms (STP topology changes, LACP suspensions, CRC errors, link flaps) into deterministic v2.0 JSON RCA payloads with P1/P2/P3 priority scoring and human-approval guardrails.
- **`auditDeviceConfig`**: Evaluates Cisco IOS-XE / ArubaOS-CX configuration blocks for SSHv2 enforcement, cleartext Telnet/HTTP exposure, default SNMPv1/v2c strings, BPDU Guard, and credential encryption.
- **`validateCutoverChecklist`**: Enforces a 10-point zero-error pre-deployment verification gate before switch cutovers.

## Usage
```bash
npm test
```

## Documentation
- [Architecture & Trust Boundaries](ARCHITECTURE.md)
- [Security Policy](SECURITY.md)

## License
MIT
