# Security Policy

## Scope & Guarantees
- **Boundary Sanitization First:** Never pass raw switch syslogs or running-configs to third-party APIs without running `sanitizeNetworkLog` locally first.
- **Zero Outbound Calls:** Executes completely offline with zero external npm dependencies.

## Reporting a Vulnerability
Do **not** open public GitHub issues for unpatched security bugs or regex bypasses. Report privately via GitHub Security Advisories on `AlainRahal/aiops-network-rca-toolkit`.
