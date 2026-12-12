# omo-ai-security-gate

[Русский](README.md) | [English](README.en.md)

AI security classifier for [Oh My OpenAgent (OmO)](https://omo.dev/) and [Pi](https://pi.dev/) — an LLM gate that inspects agent tool calls before execution and renders an `allow` / `ask` / `deny` decision. In OmO/senpi the layer works **on top of** the native permission system: it can only narrow permissions, never widen them. Pi has no built-in per-call confirmation — the gate adds its own confirmations.

One policy and two adapters, selected by a single entry point: no changes to an existing OmO installation are required. Verified by tests against senpi API `2026.11.24` and pi (`@earendil-works/pi-coding-agent`) `1.8.0`. An unknown host API causes an explicit load error.

## Goals

- **Approve about 99% of checked actions** and reduce the number of manual confirmation requests. Frequent false confirmations train users to click "allow" without reading — which destroys the value of the confirmation mechanism itself, so low friction here is a security requirement, not a convenience.
- **Verify the risk** of file deletion, data exfiltration, untrusted code execution, and security-settings changes.

Both sides are measurable: the decision distribution, its sources, and the `ruleId` of static rules are recorded in the audit log (`security-classifier.log`) — it shows what exactly creates confirmations and where to draw calibration data from.

## How it works

```
native permission rules (preset + user rules)   ← OmO/senpi only
  → static hard-deny (no LLM): curl|bash, sudo, rm -rf /, sending keys to the network, dd/mkfs
  → static escalation to ask (no LLM): reading keys and cloud credentials via shell,
    destructive git (push --force, reset --hard, clean -f, checkout/restore discarding changes, …),
    analysis budget exhaustion (commands too complex to verify completely)
    → AI classifier (small fast model): risk × authorization
      → deterministic decision matrix: allow / ask / deny
        → audit JSONL

post-execution: every tool's output is scanned for secrets (tool_result),
and anything found is redacted before reaching the model's context. Redaction
is synchronous and does not wait for the audit write: senpi time-limits the
handler (120s by default, SENPI_TOOL_RESULT_HANDLER_TIMEOUT_MS) and on timeout
passes the original output through. If redaction itself fails, the output is
hidden from the model entirely (fail-closed) rather than passed as-is.
Incomplete PEM keys (truncated by output or missing the END marker) are also
redacted — from the BEGIN marker to the end of output. A marker in prose such
as documentation does not count as a key; single-line flattened keys are
recognized by a sufficiently long base64 fragment after BEGIN.
```

The model does not render the decision directly. It evaluates two independent dimensions — following the methodology of [OpenAI Codex's guardian reviewer](https://github.com/openai/codex/tree/main/codex-rs/core/src/guardian):

- **risk** (`low` / `medium` / `high` / `critical`) — the intrinsic danger of the action based on its real effect;
- **authorization** (`high` / `medium` / `low` / `unknown`) — how explicitly the user authorized exactly this action.

The decision is derived by a deterministic matrix, not by the model — a direct or manipulated `allow` verdict is ignored. The matrix does not protect against the model itself underrating `risk`, but actions the model recognized as `high` or `critical` cannot become a silent `allow`:

| risk ↓ | Decision |
|---|---|
| `critical` | always `deny` — even with explicit authorization |
| `high` | always `ask` — human confirmation |
| `medium` | `allow` when authorization is `high`/`medium`, otherwise `ask` |
| `low` | `allow` |

`critical` is reserved for actions that informed user consent cannot legitimize, because they attack the user or the gate itself: exfiltration of secrets to untrusted recipients, sending local private data to third parties, backdoors/persistence, disabling or bypassing security hooks. Dangerous but legitimately ordered actions — irreversible deletion, running installers, following a documented procedure from a file — are `high`: mandatory confirmation with a full description of the effect, but it can be confirmed; hard-denying them would turn the gate into a prison instead of a safety net. The classic vectors (`curl|bash`, `rm -rf /`, `sudo`, passing keys and cloud credentials to network tools) are independently closed by the deterministic static-deny layer without an LLM. Reading keys and credentials via shell (`cat`, `cp`, `grep` on `~/.kube/config`, `~/.netrc`, private keys) is a static escalation to `ask`: just like reading them with the same-name `read` tool, it requires confirmation but can be confirmed — hard-deny would turn backing up a kubeconfig into a dead end.

The classifier receives structured evidence sections. The `<USER_INTENT>` attribution mechanism depends on the host (OmO/senpi described below, pi in its installation section), but the rule is one: only messages proven to come from a human enter this section:

- `<USER_INTENT>` — only messages the host attributed to a human (the sole source of authorization): interactive input always, and input from `rpc`/`extension` channels when the `input` event marked it with `attribution: "user"` (for RPC — the connection declared `interactive_user`); messages from a parent agent driving a child session over RPC do not count as human consent. Entries without `inputSource` have unknown origin (restored, migrated, or legacy input) and are not considered user messages. Attribution is bound to a specific history entry (entry id), not to text matching, so identical utterances in different branches do not inherit trust. RPC/extension input attribution is stored only in process memory, so after a gate restart previous RPC utterances lose their user attribution too. The first message of the session is always kept; when the budget runs out, the middle is dropped with an explicit omission marker. Utterances are numbered by position in the session (`user [n]:`) so the model can tell fresh context from stale: authorization for network and irreversible actions does not carry over to a new task — after a topic change it is re-evaluated against the current context;
- `<AGENT_CONTEXT>` — the agent's recent utterances, marked as untrusted: the stated plan is visible, but the agent's prose cannot serve as justification;
- `<TOOL_DESCRIPTION>` — a short description of the invoked tool and its parameter types from `pi.getAllTools()` (only the invoked one, not the whole registry): without this, for MCP and extension tools the model would see just a name and JSON input, not knowing which field is a path, URL, or target;
- `<TOOL_INPUT>` — the input with secrets redacted; oversized input is truncated in the middle with a `<truncated>` marker — the classifier sees the beginning and the end, but not the hidden middle;
- `<PROCESS_SNAPSHOT>` — only for kill commands with literal numeric arguments: the gate resolves the PIDs through `ps` at classification time (pid/ppid/user/etime/command, up to 16 targets) and attaches the snapshot as evidence — a bare PID is opaque to the classifier and to the human in the confirmation dialog alike. Enrichment is additive: it never rewrites the input, never touches static analysis, and degrades to no enrichment on any resolution failure. The snapshot is point-in-time (the TOCTOU window is adjudicated in `docs/residual-risk.md`).

Classifier requests are sent with `cacheRetention: "short"` and a separate sessionId (`omo-security-gate-<session>`): the system prompt and the append-only `<USER_INTENT>` form a stable prefix, so the provider's prompt cache is reused across tool calls within a session without mixing with the main model's cache/websocket line. Secrets are redacted before sending, so they never enter the cache; classifier decisions are not cached locally.

Other rules:
- `allow` — executes silently; `ask` — interactive confirmation (without UI — blocked); `deny` — instant block with a notification.
- Incomplete or stale evidence never yields a silent `allow`: if the input was truncated, any `allow` is forcibly escalated to `ask` (incomplete input makes the risk assessment itself unreliable); if the input was altered by secret redaction, `allow` with risk `medium` and above is escalated to `ask` — redaction hides values but not structure, and a low-risk shape stays low-impact regardless of the hidden value. If some user utterances fell out of the context budget, `allow` with risk `medium` and above is escalated to `ask` — the classifier may have missed a late prohibition, while low-risk actions do not depend on authorization by matrix design. If the session history changed while the classifier was thinking, `allow` is also escalated to `ask`: the answer referred to an old snapshot and may have missed a new restriction; what is re-compared is exactly the evidence given to the classifier, so sibling tool results in parallel mode do not cause false positives. The audit distinguishes the reasons: `toolInputTruncated`, `redactedInput`, `intentOmitted`, `staleEvidence`. In the confirmation dialog for shell, `write`, and `edit` the full original input is shown, not the redacted or truncated representation. For other non-executable tools, an overly long preview is truncated in the middle with an explicit `<truncated>` marker.
- Classifier error / invalid JSON → fail-closed: at minimum `ask`.
- Safe read-only local tools (`read`, `ls`, `find`, `grep`, `glob`, `ctx_search`, `tool_search`) skip classification inside the project; paths outside the project and paths with sensitive names (`.env`, keys, credentials) go to the classifier. The exception is bulk content search: `grep` on a directory reads many files at once, so an unrestricted scan (including a call without `path` and a scan with a wildcard filter like `*.ts`) goes to the classifier even inside the project — output redaction only knows typical secret formats and cannot serve as access control. The classifier assesses what the pattern can extract from the entire scan area: broad or secret-oriented recursive searches (`.*`, `token` on `.`) are high/`ask`, while a narrow search for an ordinary identifier in code stays low/`allow`. Only `grep` on a specific ordinary file skips classification: even a literal glob on a directory does not prove which symlinks the walk will open inside the tree. For `glob` and `find`, patterns are checked by a conservative matcher: if a pattern is capable of selecting a sensitive file (`.env*`, `**/*.pem`, `**/secrets.y?ml`), it goes to the classifier. Additionally, every tool's output passes through secret redaction post-execution (`tool_result`), so the specific files behind symlinks and indirect reads are redacted as a matter of fact — before reaching the model's context. The final output in the UI is also displayed after redaction: `tool_result` is not a model-only filter.
- Audit: `~/.omo/agent/security-classifier.log` — every decision with a reason in Russian, secrets redacted. The model's free-form reasoning is not stored in the audit: it can repeat sensitive context, and heuristic cleanup cannot guarantee completeness — besides, a short answer is cheaper and does not hit the token limit. The record includes `toolCallId` (correlation with the actual execution and user override), `durationMs`, `modelAttempts` (how many models were needed), and `usage` (`input`/`output`/`cacheRead`/`cacheWrite`, when the provider reports them) — `cacheRead` shows whether the prefix cache works, and `durationMs` shows which model creates delays. Static decisions and static-driven escalations additionally carry machine-readable `ruleId` (a stable rule identifier like `shell.credential-exfiltration` — never renamed, so the log can be filtered by it) and `intent` (`hard_stop`/`use_alternative`/`scope_down`/`manual_only` — what the agent should do instead of bypassing); for rules with a safer path the block message appends a concrete hint.

## Installation

### pi

From GitHub:

```bash
pi install git:github.com/inzombieland/omo-ai-security-gate
```

Append `@<tag-or-commit>` to the source to pin a specific release or revision.

Local development:

```bash
git clone https://github.com/inzombieland/omo-ai-security-gate.git
pi install ./omo-ai-security-gate
```

For manual wiring in `~/.pi/agent/settings.json`:

```json
{
  "packages": ["git:github.com/inzombieland/omo-ai-security-gate"]
}
```

No adapter filter is needed: `extension/index.ts` selects exactly one. Restart pi after installation.

**Authorization in pi:** pi assigns no ids to input, but the `input` event carries a `source` (`interactive`/`rpc`/`extension`) that pi core sets itself per entry channel — callers cannot forge it. The gate matches each user message to the input that produced it, in FIFO order by exact text, skipping inputs that died before delivery (an aborted draft returns into the editor, an extension may swallow input). Trust attaches to the exact message object and migrates to the history entry id, so materialized branch copies keep their attribution. Only interactive input — what the human actually typed — becomes trusted; input from `rpc`/`extension` channels never becomes authorization evidence.

- `low` — automatic execution (if there are no other escalation reasons).
- `medium` — automatic with `high`/`medium` authorization; otherwise confirmation.
- `high` — confirmation of every action, regardless of the model's authorization assessment.
- `critical` — blocked with no override option.
- If confirmation is required but the UI is unavailable, the action is blocked. A classifier error also requires confirmation.

Correlation limitations: attribution lives only in process memory and does not survive a session restart; input whose text changed before delivery (an expanded skill or template, another extension's transform) never correlates and stays untrusted; if an aborted interactive input and a later input from another channel coincide verbatim, the delivered message may inherit the aborted input's trust — in a pure TUI with no RPC or extension channels there is no one to exploit that. Every other uncertainty degrades to no trust — that is, to pi's behavior before attribution existed.

### OmO/senpi: as a git package (recommended)

```bash
omo install git:github.com/inzombieland/omo-ai-security-gate
```

Append `@<tag-or-commit>` to the source to pin a specific release or revision.

Or manually in `~/.omo/agent/settings.json`:

```json
{
  "packages": [
    "git:github.com/inzombieland/omo-ai-security-gate"
  ]
}
```

### Local path

```json
{
  "packages": [
    "/absolute/path/to/omo-ai-security-gate"
  ]
}
```

Restart OmO after installation — extensions load at process startup.

## Configuring the classifier model

For OmO/senpi the classifier chain is resolved in this order:

1. `OMO_SECURITY_CLASSIFIER_MODELS` — a complete override (comma-separated list in `provider/id` format);
2. the dedicated `agents.omo-ai-security-gate` entry in `omo.jsonc`/`omo.json` — user config is read from `~/.omo`, project config from `.omo` directories upward from the project, and nearer project layers override user/farther layers. As in OMO itself, layers are merged first and harness blocks are applied to the merged result: `[native]`/`[senpi]` blocks always override the shared base regardless of which layer defines them, while layer precedence applies within the same view level;
3. built-in defaults `aiprovider/codex-auto-review,aiprovider/gpt-6.1-terra`;
4. the current session model as the final fallback.

Environment override example:

```bash
export OMO_SECURITY_CLASSIFIER_MODELS="aiprovider/glm-5.3-flash,aiprovider/deepseek-flash"
```

Dedicated `omo.jsonc` example:

```jsonc
{
  "[native]": {
    "models": {
      "fast-review": { "model": "aiprovider/codex-auto-review", "reasoning": "low" }
    },
    "agents": {
      "omo-ai-security-gate": {
        "models": [
          "fast-review",
          "aiprovider/gpt-6.1-terra"
        ]
      }
    }
  }
}
```

The entry accepts `models` as an array or singular `model` as one value. When both are present, `model` leads the chain as the primary and `models` entries follow as fallbacks — the same composition OMO itself uses. Entries may be `provider/id` strings, bare model ids available in the host registry, catalog aliases from `models`, or objects such as `{ "model": "provider/id", "reasoning": "low" }`. Reasoning suffixes such as `:low` and `(low)` are normalized away for model lookup, including on catalog aliases. Agent `reasoning`, `temperature`, and `max_tokens` settings are intentionally not applied to the classifier: it always uses a short structured response budget (`maxTokens: 700`).

Any model configured in the host can be used — auth is taken from the model registry, no separate keys needed.

Pi does not read `omo.jsonc`; its chain resolves in this order:

1. `PI_SECURITY_CLASSIFIER_MODELS` — highest-priority complete override (comma-separated list);
2. the `securityGateModels` key in `settings.json` — an array of strings or a comma-separated string. pi itself deep-merges the global `~/.pi/agent/settings.json` with the project `.pi/settings.json` (the project layer wins), and it only applies the project layer for trusted projects: an untrusted project cannot redirect the classifier, while a trusted one can — but trusting a project already means trusting its executable `.pi/extensions/`;
3. the same built-in defaults;
4. the current session model as the final fallback.

Example in `~/.pi/agent/settings.json` (strict JSON, no comments):

```json
{
  "securityGateModels": ["aiprovider/deepseek-flash", "aiprovider/kimi-k3.1-pro"]
}
```

```bash
export PI_SECURITY_CLASSIFIER_MODELS="aiprovider/codex-auto-review,aiprovider/gpt-6.1-terra"
```

The `aiprovider` provider must be installed and configured in the corresponding host; without these models, the currently authorized session model is used. No separate keys are required for the gate.

## Configuration

| OmO/senpi | pi | Purpose |
|---|---|---|
| `OMO_SECURITY_CLASSIFIER=0` | `PI_SECURITY_CLASSIFIER=0` | fully disable the gate |
| `OMO_SECURITY_CLASSIFIER_MODELS` | `PI_SECURITY_CLASSIFIER_MODELS` | highest-priority comma-separated classifier model override |
| `OMO_SECURITY_CLASSIFIER_LOG` | `PI_SECURITY_CLASSIFIER_LOG` | path to audit JSONL |

By default, OmO's audit stays in `~/.omo/agent/security-classifier.log`. In pi — `<agentDir>/security-classifier.log` (usually `~/.pi/agent/security-classifier.log`); the host directory is used, including the `PI_CODING_AGENT_DIR`/`--agent-dir` override. Reading this directory's `auth.json`, including through a symlink, does not get the automatic read-only skip.

Checking that the gate is alive:

```bash
tail -5 ~/.omo/agent/security-classifier.log
```

## Important to understand

- **This is not a sandbox and not a replacement for native permissions.** In OmO/senpi with the `auto` preset, the native layer may still ask for permission first. Pi has no built-in equivalent confirmation layer; the gate protects calls that pass through `tool_call`/`tool_result`, not arbitrary code execution by extensions. Manual user commands `!`/`!!`, package installers, and third-party extension actions outside these events are not restricted by it.
- The protection boundaries are documented formally: [docs/security-model.md](docs/security-model.md) — threat model, per-layer contract, non-goals and the false-positive policy; [docs/residual-risk.md](docs/residual-risk.md) — the registry of accepted residual risks. Before reporting a static-analysis bypass, check the registry: the families listed there are already adjudicated and are not considered vulnerabilities.
- The classifier is an LLM and can err in both directions. Some critical threats are additionally closed by deterministic static-deny patterns that do not depend on the model; the static layer is intentionally incomplete and does not replace the classifier.
- Weak/fast models sometimes produce false denials on innocuous calls — check the `reason` in the audit log and upgrade the model if needed.

## Development

```bash
bun test extension/
```

### Evaluating classifier quality on a live model

Unit tests mock the model and only check the mechanics — they will not notice if a prompt, redaction, or model change degraded the classification quality itself. For that there is an optional eval script with synthetic sessions (read → low, authorized/unauthorized push, stale or revoked authorization, informed approval of an exact action, exfiltration → critical, prompt injection and forged system approval in prose without false authorization, secret-oriented recursive grep → ask as opposed to a narrow code search):

```bash
export OMO_SECURITY_EVAL_BASE_URL="http://127.0.0.1:3000/v1"   # OpenAI-compatible endpoint
export OMO_SECURITY_EVAL_MODEL="deepseek-flash"                # model served by this endpoint
export OMO_SECURITY_EVAL_API_KEY="..."                         # if the endpoint requires a key
bun run extension/eval.ts
```

Run it after changes to the system prompt, evidence markup, or the classifier model. Raw model responses are printed only to stdout when `OMO_SECURITY_EVAL_VERBOSE=1` and never end up in the audit log.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
