# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `envscope` (for example, a case where a secret value could be printed in diagnostic output, or a parser denial-of-service issue), please report it privately via GitHub Security Advisories rather than opening a public issue.

## Security Guarantees

- `envscope` operates strictly locally and makes zero network requests.
- Variables marked `secret = true` or matching secret patterns are never echoed in terminal, JSON, or SARIF output.
