# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue with vulnerability details.

Use GitHub private vulnerability reporting:

https://github.com/inzombieland/omo-ai-security-gate/security/advisories/new

Include in the report:

- the affected version or commit and host (`pi` or OmO/senpi);
- reproduction steps or a proof of concept;
- the impact, especially credential exposure, command execution, or a gate bypass;
- relevant audit entries with all secrets removed.

Do not attach real credentials, private keys, or sensitive user data. Redact them or replace them with synthetic examples. Test only against systems and accounts you own.

If private vulnerability reporting is unavailable, open a minimal public issue asking for a private contact channel, but do not include vulnerability details.

## Scope

Before reporting, check [docs/security-model.md](docs/security-model.md) and [docs/residual-risk.md](docs/residual-risk.md): the threat-model boundaries, non-goals, and adjudicated residual-risk families are decided there. A finding inside a listed residual family — or outside the documented threat model — is not a vulnerability. Conversely, the "never residual" list in the security model defines what is always in scope no matter how contrived the input.

Reports are especially important for:

- bypasses of the static deny layer or credential-access protections;
- fail-open behavior after classifier errors, timeouts, or malformed output;
- secrets reaching the model context, provider cache, audit log, or UI without redaction;
- forged or incorrectly attributed user authorization evidence;
- supply-chain or package-installation weaknesses.

The classifier is an LLM and can make mistakes. A single incorrect risk assessment is not automatically a vulnerability, but a reproducible prompt-injection, evidence-handling, or authorization bypass should be reported.

## Supported Versions

This project is pre-1.0. Until the first tagged release, only the latest `main` commit is supported. After releases start, only the latest tagged release is supported.

| Version | Supported |
| --- | --- |
| Latest `main` / latest tagged release | Yes |
| Older commits or tags | No |

## Disclosure

Reports are investigated privately. Once a fix is available, disclosure is coordinated with the reporter. As a small community project, no response-time SLA is guaranteed.
