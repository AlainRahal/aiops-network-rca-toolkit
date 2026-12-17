# aiops-network-rca-toolkit

Zero-dependency AIOps utility for sanitizing network/field syslogs before LLM processing, synthesizing structured JSON Root Cause Analysis (RCA) payloads, and validating L2/L3 switch cutover readiness.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([LinkedIn](https://www.linkedin.com/in/alain-rahal-it/) · [GitHub](https://github.com/AlainRahal)).

## Capabilities
- **`sanitizeNetworkLog`**: Masks IPv4 addresses, MAC addresses, SNMP community strings, and inline secrets before sending diagnostics to any AI model.
- **`synthesizeRcaPayload`**: Maps L1/L2/L3 syslog symptoms (STP topology changes, LACP suspensions, CRC errors, link flaps) into deterministic JSON with human-approval guardrails.
- **`validateCutoverChecklist`**: Enforces a 10-point pre-cutover readiness audit before production switch deployment.

## Usage
```bash
npm test
```

## License
MIT
