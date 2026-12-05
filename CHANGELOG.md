# Changelog

## 0.1.0 — 2026-12-05

Initial project release.

### Added

- AI security gate for OmO/senpi and Pi with `allow` / `ask` / `deny` decisions based on risk and authorization assessment.
- Deterministic static-deny layer for critical shell scenarios and static escalation of credential reads to confirmation.
- Secret redaction before evidence is sent to the classifier and post-execution redaction of tool output.
- Fail-closed handling of classifier errors, invalid JSON, truncated/redacted evidence, and stale history snapshots.
- Audit JSONL with redaction, correlation IDs, classifier latency, and usage metrics.
- Adapters for OmO/senpi and Pi, including conservative Pi mode without trusted user attribution.
- Eval script for checking classifier quality against a live OpenAI-compatible model.
- Bilingual documentation covering installation, configuration, limitations, and development.
- Apache-2.0 licensing, `NOTICE` with OpenAI Codex attribution, `SECURITY.md`, `CONTRIBUTING.md`, and GitHub Actions CI.

### Verified

- `bun test extension/` — 382 tests, 1262 assertions.
- `bun run typecheck` / `tsc --noEmit`.
