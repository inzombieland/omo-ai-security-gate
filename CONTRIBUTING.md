# Contributing

## Development setup

Use the Bun version from `packageManager` in `package.json`.

```bash
git clone https://github.com/inzombieland/omo-ai-security-gate.git
cd omo-ai-security-gate
bun install --frozen-lockfile
```

## Verification

Run before opening a pull request:

```bash
bun test extension/
bun run typecheck
```

Security-sensitive changes need a regression test, especially changes to static deny rules, secret redaction, authorization evidence, or fail-closed behavior.

## Pull requests

- Keep one problem or feature per pull request.
- Update `README.md` and `README.en.md` together when user-facing behavior, installation, or configuration changes.
- Do not commit real credentials, private keys, audit logs, or sensitive user data.
- Do not weaken fail-closed behavior to make tests or installation easier.
- For classifier prompt or evidence-format changes, run the live-model eval described in the README when a suitable endpoint is available.
- Before changing any static-analysis or decision-matrix verdict, read [docs/security-model.md](docs/security-model.md) and check [docs/residual-risk.md](docs/residual-risk.md): adjudicated residual families are not fixed without field evidence, and new rules must state their false-positive cost.

## Security reports

Do not report vulnerabilities in public issues or pull requests. Use the process in [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0. If you copy or adapt third-party material, preserve its license and attribution notices and mention it in the pull request.
