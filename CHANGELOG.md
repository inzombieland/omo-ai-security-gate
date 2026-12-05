# Changelog

## Unreleased

### Added

- Pi classifier model chains can now be configured through the `securityGateModels` key in pi's `settings.json` (array or comma-separated string), merged by pi across the global and trusted project layers. `PI_SECURITY_CLASSIFIER_MODELS` remains the highest-priority override.

## 0.3.0 — 2026-12-05

### Fixed

- Catalog aliases referenced with a reasoning suffix (for example `fast:low`) now expand to the catalog target instead of degrading to the unresolvable alias name.
- When both singular `model` and `models` are present on `agents.omo-ai-security-gate` — within one file or merged across layers — `model` now leads the chain as the primary and `models` entries follow as fallbacks, matching OMO's own composition, instead of `model` being silently dropped.
- Queued RPC/extension user input is now correctly attributed as user intent: senpi emits `started` immediately before the delivering `message_start`, and the previous adjacency heuristic mistook that ordering for an already-delivered message and dropped the correlation, so prior user authorization was silently lost.
- Credential-taint clearing on shell variable reassignment now only applies when the assignment provably runs in the current shell; reassignments inside subshells, pipelines, background jobs, or behind `&&`/`||` no longer downgrade the hard private-key exfiltration deny to a confirmation prompt.
- Session-keyed RPC input attribution state is now released on `session_shutdown` instead of being retained for the lifetime of the process (state survives `reload`, which keeps the session alive).

## 0.2.0 — 2026-12-05

### Added

- OmO/senpi classifier model chains can now be configured through the dedicated `agents.omo-ai-security-gate` entry in `omo.jsonc`/`omo.json`, including user/project layering, profiles, catalog aliases, object entries, and bare model ids. `OMO_SECURITY_CLASSIFIER_MODELS` remains the highest-priority override; Pi behavior is unchanged.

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
