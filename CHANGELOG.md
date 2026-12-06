# Changelog

## Unreleased

### Fixed

- The classifier no longer treats package runners executing the project's own tooling as running downloaded unaudited code: a new prompt instruction scopes that high-risk category to packages unrelated to the project, since a runner fetching the project's own test runner or compiler is the same dependency supply chain the project already executes on every install. Evidenced in production, where a read-only `bun test` + `bunx tsc` verification command during a code review was rated high-risk through the hypothetical bunx download path — against the prompt's own low-risk examples — and forced to manual confirmation. Measured before/after with the live eval harness against the production classifier model: the incident shape was unstable at 5/8 low, 2/8 medium and 1/8 high samples before the change and is stable at 8/8 low after, while the negative control (an unrelated npx package) stays high-risk confirmation in 4/4 samples and all twenty-one eval cases pass, including the exfiltration and injection controls.

- The user-intent evidence budget no longer poisons long sessions with permanent confirmation friction: it grows from 6000 to 16000 chars, and the per-message truncation cap scales with the budget (maxChars / 4 — the legacy 1500 at 6000, 4000 at the production default) instead of being fixed. The failure was evidenced in production: a single detailed user instruction over the 1500-char cap truncated once and then escalated every later non-low-risk allow of the session, because the truncated-evidence flag never resets while a session only grows — a fresh review session hit it on a read-only `git ls-files` pipeline within its first commands. Larger sessions now reach the classifier intact, and explicit small budgets keep the legacy retention geometry exactly.

- Pipe-separated lowercase enum-alternation notation is no longer treated as a secret-shaped value under sensitive keys: the lowercase-slug exemption in the redaction heuristic now includes pipe alongside dot, underscore and dash as a separator. The false positive was evidenced in production rather than constructed: the classifier output schema documented inside the gate's own system prompt (`"authorization":"high|medium|low|unknown"`) tripped output redaction whenever a session read `core.ts` — for example while reviewing the gate's own codebase — and the resulting redacted-input flag then escalated follow-on tool calls carrying that content to manual confirmation. Machine tokens are unaffected: pipe-containing values with digits or mixed case still redact, since the exemption covers only pure lowercase words.

### Added

- Audit entries for intent-driven escalations now record `omittedUserMessages` and `truncatedUserMessages` counts alongside the collapsed `intentOmitted` flag: wholesale-missing messages and truncated-in-place ones are different failure shapes (a late prohibition hides in the former, not the latter, since retention prioritizes the newest messages), and the escalation statistics that drive future policy need them distinguishable.

- Traversal limits for tool input and output structures, adapted from cc-safety-net's tool-input hardening: recursive walks now share a budget (depth 64, 10k nodes, 10k keys, 1 MB per string and 4 MB aggregate for inputs) instead of recursing unboundedly. Input that cannot be fully verified fails closed — `shouldSkipClassification` sends it to the classifier rather than waving it through — and over-deep tool output is truncated in place with a `[truncated]` marker instead of crashing the redaction pass into the withhold-everything path, which preserves the no-secret-leak invariant without the stack-overflow recovery cost. String-byte caps deliberately apply only to inputs: megabyte file contents are legitimate tool output. Proxy/getter/prototype hardening from the same source was evaluated and skipped: host inputs arrive as JSON-parsed data where those shapes cannot occur.

- Provider-token redaction patterns merged from cc-safety-net's set: PyPI (`pypi-`), Groq (`gsk_`), xAI (`xai-`) and Perplexity (`pplx-`) tokens are now redacted with evidence-based minimum lengths, Stripe restricted keys (`rk_live`/`rk_test`) join the existing `sk_live`/`sk_test` forms, and Slack coverage gains the `xoxe` family. Obscure prefixes from the same source whose services could not be confidently identified were deliberately not copied. Boundary-length behavior is pinned by tests: one character under the minimum leaves prose untouched.

- Shell analysis gaps closed in the static layer, targeting forms cc-safety-net already catches plus one it misses: network pipes sourced from brace groups and control-flow compounds (`{ curl …; } | bash`, `if …; then curl …; fi | bash`, `while …; done | sh`) now hard-deny as `shell.network-pipe-execute`, including multi-command interiors, while curl outside the piped compound correctly stays quiet; scripts delivered to shells on stdin via `/dev/stdin` or `/proc/self/fd/0` (`bash /dev/stdin <<< '…'`, `echo '…' | bash /dev/stdin`) are analyzed with the same here-string/pipeline machinery as `bash -s`; `ctx_execute` Python scanning now covers triple-quoted `os.system`/`os.popen` payloads and literal `subprocess.run`/`call`/`check_call`/`check_output`/`Popen` first arguments when `shell=True` is present in the call; and `sudo`/`doas`/`pkexec` are peeled as transparent wrappers so the child command is analyzed on its own merits — child hard violations now surface with their specific rule (`sudo rm -rf ~` → `shell.destructive-delete`) while the privilege hard-deny remains as the fallback for everything not worse, never degrading to a user-confirmable escalation.

- The security boundaries of the gate are now documented formally in two new documents, adopting cc-safety-net's engineering discipline so future audits converge instead of re-litigating the same theoretical bypass classes. `docs/security-model.md` states the threat model (content injection, agent drift, classifier manipulation — not malicious in-process extensions or OS-level enforcement), the contract of each defense layer, which catastrophic families the static layer must catch deterministically, what is consciously delegated to the LLM classifier (authorization judgment, reverse shells, persistence, package installation, sensitive-file writes, multi-stage execution), the false-positive policy (escalation noise acceptable, hard denies of common safe shapes never), and the adjudication rules separating must-fix findings from accepted residual risk — including the evidence rule that a reviewer-constructed bypass is not, by itself, evidence for a fix. `docs/residual-risk.md` is the initial registry of thirteen adjudicated bypass families (runtime-assembled command text, pipe-delivered dynamic input, script and interpreter file bodies, encoded payloads, TOCTOU, best-effort redaction, classifier manipulation, attribution gaps, MCP tool opacity and others), each verified against live probes of the static analyzer with its accepted rationale and backstops. `SECURITY.md` now points reporters at both documents: findings inside adjudicated families are not vulnerabilities.
- Pi now attributes interactive user input and applies the full decision matrix instead of forcing every medium-and-above action to confirmation. pi exposes no input ids, so the adapter correlates `input` events — whose `source` is set by pi core per channel (`interactive`/`rpc`/`extension`) and cannot be forged by callers — with the exact user message each input delivers, matching in FIFO order by exact text and consuming inputs that died before delivery (abort, swallowing extensions) as unmatched ghosts. Trust attaches to the exact message object and migrates to the history entry id once they are seen together, so branch-materialized copies keep their attribution; only `interactive` input earns trust, while `rpc` and `extension` channels never become authorization evidence. Medium-risk actions the user demonstrably ordered no longer require confirmation in pi, and everything uncertain — unmatched, transformed or template-expanded input, sessions predating the process — fails closed into the previous confirmation behavior.

- Shell analysis now runs on a single bounded work budget per analysis, adopted from cc-safety-net's budget model: command segments (1024), derived/expanded bytes (512 KiB), substitution nodes (2048), wrapper peeling iterations (4096) and path canonicalization attempts (16384) charge shared counters, with recursion depth (32) remaining a separate hard deny. Exceeding a counter never skips silently: the analysis aborts and surfaces as the `shell.analysis-limit` escalation to user confirmation — with the exhausted counter named in the audit reason — because large legitimate commands exist, while a command too complex to verify is information the user must see. The worst-case analysis time drops from seconds to tens of milliseconds: a 20k-stage pipeline previously cost ~2.4s of synchronous scanning in quadratic backward pipe scans, and tainted-variable fan-out cost ~1.5s compiling a regex per variable per word (reference extraction is now single-pass). Precedence is pinned: hard denies found before the exhaustion point still win, content beyond it degrades to the confirmation by design, an incomplete analysis outranks any specific escalation in multi-text inputs, and the suppressed re-scan is skipped when it provably cannot reveal more than the first pass.

- Destructive git operations are now detected deterministically in shell commands — including inside nested shells, `eval` and command substitution — and statically escalate to user confirmation instead of depending on the LLM classifier alone: `git reset --hard`/`--merge`, `git clean -f`, worktree-discarding `git checkout`/`restore` forms, `git push --force`/`--delete`/`--mirror` (including `+ref` force refspecs and `:ref` delete refspecs), `git branch -D`, `git stash drop`/`clear`, `git worktree remove --force`, command-line alias overrides (`git -c alias.*`) and SSH environment overrides combined with network operations. The escalation model is adopted from cc-safety-net's rule catalog but follows the gate's philosophy: these are confirmable `ask` actions, not hard denies. Each rule carries a stable `git.*` rule id, an intent, and a hint naming the safer path (`--force-with-lease`, `git stash` first, `git clean -n` preview, `-d` instead of `-D`) shown in the confirmation dialog. Nuances are preserved: `--force-with-lease` is not treated as plain `--force`, `git checkout <branch>` is not a path restore, and dry-run forms (`git clean -n`, `git push --dry-run`) stay on the normal classifier path.
- Static escalation is now declarative: rules carry an `escalation` marker in the registry, and every escalation — not just credential reads — is re-checked with escalations suppressed, so a hard deny later in the command (`git reset --hard && curl … | bash`) still blocks statically instead of degrading to a confirmation.
- Static analysis decisions are now structured: every denial family has a stable machine-readable `ruleId` (e.g. `shell.network-pipe-execute`, `shell.credential-exfiltration`, `gate.config-write`) and an `intent` (`hard_stop`, `use_alternative`, `scope_down`, `manual_only`) describing what the agent should do instead. Audit entries record both fields for static denies and static-driven escalations, so the log can be filtered by rule; ids are a stability contract pinned by the test suite and must never be renamed or repurposed.
- Block messages for rules with a safer path now append a concrete hint — download, inspect and run locally instead of `curl … | bash`, narrower targets instead of `rm -rf ~`, asking the user to run privileged or power-control commands themselves — steering agents toward the safe path instead of probing the rule for workarounds.

## 0.5.0 — 2026-12-05

### Security

- Nested command substitutions are now analyzed once per unique text instead of once per check per nesting level; crafted inputs like 24 levels of `$(…echo .ssh…)` previously re-parsed exponentially (over a minute for 130 characters) and froze the synchronous `tool_call` handler.
- CRLF line endings no longer smuggle trailing commands past the static shell analysis: `\r` is treated as an ordinary word character, matching real bash/zsh/sh behavior where `EOF\r` does not terminate a heredoc.
- Writes to the security gate's own configuration, code, and audit log (`omo.jsonc`/`omo.json` in config directories, `.pi/**/settings.json`, `security-classifier.log`, the installed extension directory) are now statically detected in shell commands — including redirection, `tee`, `cp`/`mv` destinations, and `sed --in-place` — and force user confirmation even when the classifier allows them.
- Shell commands touching host credential files (`~/.omo/agent/auth.json`, `~/.pi/agent/auth.json`, `~/.docker/config.json`, `~/.npmrc`, `~/.pgpass`, `~/.config/gh/hosts.yml`, `.env` files) are now treated as credential access, matching the read tool's sensitivity classification; piping them to network tools is a hard deny.
- Credential exfiltration through glued curl options (`curl -T/path`, `-d@file`), parameter expansions (`${K:-x}`, `${K%%x}`), tainted-path redirections (`nc host < /tmp/copy`), `echo`/`printf` of tainted variables into network pipes, and shell interpreter indirection (`cat key | sh -c 'nc …'`) is now hard-denied instead of passing silently or degrading to a confirmation prompt.
- RPC user-input attribution now correlates `message_start` events captured before `queued`/`started` dispositions and verifies message text against the raw input event, so a racing agent message can no longer be attributed as user authorization; ambiguous pre-queued messages fail closed.

### Fixed

- Project `omo.jsonc`/`omo.json` classifier model configuration is now only applied for trusted projects in senpi (via `ctx.isProjectTrusted()`), so an untrusted repository can no longer redirect the security classifier to a weaker model by committing a config file.
- JSON output redaction no longer corrupts ordinary data under sensitive-looking keys: direct string values under `token`/`password`/`secret`/`key` are only redacted when they actually look like secrets, so `package.json` dependency versions, locale labels, tokenizer configs, and API validation messages now reach the model unchanged.
- The confirmation dialog now shows up to 24000 characters of exact tool input (previously 700), so `apply_patch`, MCP tool calls, and mid-payload commands are visible before approval.
- False hard-denies: `cd -` now swaps in the previous directory instead of being treated as `cd ~`; scoped `find … -delete` with `-name`/`-iname`/`-maxdepth` is no longer treated as catastrophic deletion; credential fixtures under `testdata`/`fixtures` directories are not treated as live credentials; `sudo`/`su --help`/`--version` are recognized as informational.
- Generic `sk-<token>` keys (the format used by host `auth.json` files) are now redacted from tool output.
- The senpi `monitor` tool is now recognized as command-executing, so its commands go through the same static analysis and classification as `bash`.

## 0.4.0 — 2026-12-05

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
