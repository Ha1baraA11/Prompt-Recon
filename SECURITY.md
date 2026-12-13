# Security Policy

## Privacy model

Prompt-Recon runs scans locally and offline. It never sends candidate values or scanned file contents over the network, and it does not contact providers to check whether a credential is valid. Console and machine-readable reports redact matched values by default. Baselines contain fingerprints only, not candidate values.

## Supported versions

- `1.1.x`: supported for security fixes.
- Versions earlier than `1.1.0`: upgrading to the latest `1.1.x` release is recommended.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through [GitHub Security Advisories for Ha1baraA11/Prompt-Recon](https://github.com/Ha1baraA11/Prompt-Recon/security/advisories/new). Include the affected version, impact, and steps to reproduce when possible. Do not disclose an unpatched issue in a public issue or discussion.
