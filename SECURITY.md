# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security flaw in any script, workflow, or configuration template in `govsec-agent-skills`:

1. Do **not** open a public GitHub issue with exploit details.
2. Use GitHub's **Private Vulnerability Reporting** under the **Security -> Advisories** tab in this repository.
3. Include affected file path, reproduction steps, and potential impact.

## Responsible Use Notice

The `audit_http_tls.py` script performs live TLS and HTTP header inspection. Run it only against infrastructure you own or have explicit written authorization to assess.
