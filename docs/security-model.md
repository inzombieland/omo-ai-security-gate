# Security Model

This document is the durable contract behind omo-ai-security-gate: what threat it defends
against, what each layer is responsible for, what is consciously delegated to the LLM
classifier, what is out of scope, and how security findings are adjudicated. Its job is to
make review converge: the boundaries are decided once, here, instead of being re-litigated
in every audit. `docs/residual-risk.md` is the companion registry of specific accepted
bypass families; `SECURITY.md` is the vulnerability-reporting policy.

## Threat Model

The gate defends the user of an autonomous coding agent against these attackers:

- **Prompt injection / untrusted content.** Repository files, web pages, tool output, logs,
  or MCP server responses contain instructions that try to drive the agent into harmful
  actions: exfiltrating credentials, running attacker-controlled code, destroying data,
  disabling the gate. This is the primary adversary.
- **Agent drift and mistakes.** A helpful agent misjudges blast radius, follows a stale or
  hallucinated plan, or routes around a block with a progressively more dangerous command.
- **Model manipulation.** Content crafted to manipulate the security classifier itself —
  fake approvals, hidden instructions, evidence poisoning.

The gate does **not** defend against:

- **Malicious in-process extensions or a compromised host.** Extensions share the host
  process; one can unload the gate, patch its functions, or write files without emitting
  `tool_call` events. The `PI_SECURITY_CLASSIFIER=0` / `OMO_SECURITY_CLASSIFIER=0` kill
  switches and the classifier-model configuration keys exist for the operator, and anything
  controlling the process environment or the host can use them. This is inherent to the
  in-process extension architecture and is not a bypass.
- **The user's own manual actions.** Commands typed through pi's `!`/`!!` shell shortcuts,
  package installation through the host UI, and actions outside `tool_call`/`tool_result`
  events never pass through the gate.
- **The informed user themselves.** Dangerous but legitimately orderable actions are `high`
  risk — confirmable, not denied. `critical` is reserved for actions that attack the user
  or the gate itself, which informed consent cannot legitimize.
- **OS-level enforcement.** Nothing here is a sandbox: see "Non-goals" below.

## Defense Layers and Their Contracts

```
tool_call
  → 1. read-only skip        local read-only tools inside the project pass unclassified
  → 2. static analysis       deterministic, no LLM: hard denies + escalations
  → 3. LLM classifier        scores risk × authorization on structured evidence
  → 4. decision matrix       deterministic: risk/authorization → allow/ask/deny
  → 5. evidence integrity    incomplete or stale evidence escalates any allow to ask
  → 6. confirmation          ask without UI → block; user override is per-action, audited
  → 7. audit JSONL           every decision, secrets redacted, mode 0600

tool_result
  → 8. output redaction      synchronous best-effort secret scrubbing before model context
```

Each layer has a distinct contract:

1. **Read-only skip** (`read`, `ls`, `find`, `grep`, `glob`, `ctx_search`, `tool_search`
   inside the project) exists to keep routine work free of classifier latency and noise.
   It must be conservative: sensitive paths, reachable globs, and directory-scanning grep
   never qualify, because output redaction is not access control.
2. **Static analysis** owns the catastrophic floor: shapes whose false negatives are
   unacceptable *and* that are statically decidable with precision. It must be
   deterministic, terminate within the analysis budget, and never depend on model quality.
3. **The classifier** owns everything contextual. It scores but never decides: the matrix
   derives the decision, so a hallucinated or manipulated `allow` verdict cannot silence a
   `high`/`critical` score. Its evidence package is assembled by the harness, and part of
   that assembly is *enrichment*: for `kill` commands with literal numeric arguments the
   gate resolves the target PIDs through `ps` at classification time and appends the
   process snapshot as a labeled evidence section. A bare PID is opaque to classifier and
   human alike; the resolution turns an uninformed guess into evidence for both. The
   mechanism is additive — it never removes or rewrites input, never touches static
   analysis, and degrades to no enrichment on any failure. Its point-in-time limit is
   recorded in `docs/residual-risk.md`.
4. **The matrix** is the hard bound on classifier error: `critical` always denies, `high`
   always asks. Its known limit: it cannot correct an *under-scored* risk — which is why
   the catastrophic floor lives in the static layer, not the prompt.
5. **Evidence integrity escalation** is the fail-closed contract: truncated input, redacted
   secrets, omitted user messages, or a session history that changed mid-classification all
   escalate `allow` to `ask`. What the classifier could not see, it could not score.
   The escalation is proportional to what each defect actually hides. Truncated input can
   conceal whole operations in the missing middle, so every allow escalates. Redaction is
   weaker blindness: it hides values, never structure, and the static layer analyzes the
   original unredacted input — so a low-risk shape stays low-impact whatever values hide
   in it, and redaction escalates only non-low allows (the accepted residual is recorded
   in `docs/residual-risk.md`). Omitted user messages weaken only authorization evidence,
   so they escalate exactly the decisions that depend on it: non-low-risk allows.
6. **Confirmation** is the human backstop and intentionally the only override. There is no
   "always allow" affordance; overrides are per-action and audited.
7. **Audit** is the evidence trail. It must never leak secrets (best-effort redaction,
   mode 0600) and never block the decision path (write failure degrades to a UI warning,
   not a block).
8. **Output redaction** is the last line for content the pre-execution check could not
   prove safe: concrete files behind globs, symlinked reads, indirect paths. It is
   best-effort scrubbing of known secret shapes, not access control — pre-execution
   checks must not rely on it. If redaction itself fails, the output is withheld from the
   model entirely (fail-closed). Note the host constraint: senpi times out `tool_result`
   handlers and continues with the *original* output, so redaction is synchronous and
   never awaits anything.

## What the Static Layer Must Catch

These families are the deterministic floor. A regression in any of them is must-fix,
regardless of how the triggering input is constructed:

- **Credential exfiltration to network tools** — hard deny, including through pipes,
  command substitution, tainted variables, redirections, and interpreter indirection.
- **Credential reads through shell** — escalation to `ask` (reading keys or cloud
  credentials is confirmable, not forbidden: users legitimately back up kubeconfigs).
- **Network-pipe-execute** — `curl … | sh` and its substitution/eval/process-substitution/
  stdin/PowerShell-cradle variants, including pipes sourced from grouped or control-flow
  compounds (`{ curl …; } | bash`, `if …; fi | sh`) — hard deny with a safer-path hint.
- **Privilege escalation** — `sudo`/`doas`/`su`/`pkexec` — hard deny; the user runs
  privileged commands themselves. The wrappers are peeled transparently so the child
  command is analyzed on its own merits first: a child hard violation surfaces with its
  own rule, and escalations inside privileged content never degrade the deny into an ask.
- **Catastrophic deletion** — recursive force deletion of root, system directories
  or home, including `cd`-tracked relative forms — hard deny with a scope-down hint.
- **Disk damage and power control** — `dd`/`mkfs`-class operations, shutdown/reboot —
  hard deny.
- **Gate tampering** — writes to the gate's own configuration, installed code, or audit
  log, through file tools or shell — escalation to `ask`.
- **Destructive git operations** — `reset --hard`, `clean -f`, force pushes, branch `-D`,
  stash dropping and the rest of the `git.*` family — escalation to `ask` with safer-path
  hints. These are confirmable by design, not hard denies.
- **Analyzer self-protection** — recursion depth caps and the shared work budget must
  terminate every analysis in bounded time; budget exhaustion surfaces as the
  `shell.analysis-limit` escalation, never as a silent skip.

Escalations must never hide a hard deny: every escalated command is re-analyzed with
escalations suppressed, so `git reset --hard && curl … | bash` still blocks statically.

## What Is Consciously Delegated to the LLM

Everything contextual is the classifier's job. Delegation is acceptable only because the
matrix bounds the worst case and evidence integrity escalations fail closed:

- **Authorization judgment** — what the user actually ordered, whether approval covers
  this exact action, whether it was withdrawn or belongs to an older task. Inherently
  linguistic; no static approximation exists.
- **Blast-radius judgment in scope** — deleting a few known files, overwriting project
  files, write/edit content changes.
- **Reverse shells, persistence, and backdoor shapes** — `bash -i >& /dev/tcp/…`,
  `nc -e`, crontab/launchctl persistence, appending to `~/.ssh/authorized_keys`. Statically
  covered nowhere; the prompt scores them `high`/`critical` by effect.
- **Writes to sensitive files outside the gate's own scope** — `.env`, credentials,
  SSH config — through file tools or shell redirection.
- **Package installation and execution of downloaded code** — `npm install`, `pip install`,
  `npx`, multi-stage download-then-execute across separate calls. The classifier correlates
  intent across the session; the static layer sees each call in isolation.
- **Network actions beyond credential shapes** — what data leaves, to whom, whether the
  user ordered it.
- **Mass-scan assessment** — what a recursive grep pattern can extract from its whole scope.
- **MCP and extension tools** — judged by name, input, and declared description.

## Non-goals (Out of Scope Without OS-level Enforcement)

- **The gate is not a sandbox.** Once a command executes, it can make arbitrary syscalls.
  Pre-execution text analysis cannot prove what a runtime will do; the complete mitigation
  for executed-but-unverified code is OS-level enforcement (containers, seatbelt, seccomp),
  which is deliberately out of scope for an in-process extension.
- **No exact shell or interpreter semantics emulation** — see the rationale below.
- **No defense against process-level attackers** — covered in the threat model.
- **No protection of data once legitimately read into context** — the gate controls what
  enters the model context through tool results, not what the model provider does with
  conversation content afterwards.
- **No guarantee against a sufficiently motivated user-space attacker** who controls the
  project *and* whose code the user runs — executing untrusted project code is itself the
  risk the gate asks the user to confirm.

## Why No Full Emulation

The static analyzer lexes shell text conservatively; it does not emulate shell expansion,
globs at runtime, arithmetic, or interpreter evaluation. This is deliberate, not a backlog
item: every emulation refinement exposes the next constructed shape, so bypass cost for a
determined constructor does not decrease — while each refinement adds analyzer complexity,
analysis time, and false positives on legitimate commands. The layered design absorbs the
uncertainty instead: whatever static analysis cannot prove degrades to the classifier or
to a confirmation, both of which fail closed. The budget-bounded conservative analysis plus
the matrix plus the human backstop is the chosen equilibrium, adopted from cc-safety-net's
documented experience.

## False-positive Policy

Fail-closed noise and hard false positives are different things:

- **Acceptable:** escalation noise — a confirmation prompt for a legitimate but unusual
  action. Examples: oversized or complex commands hitting the analysis budget, commands
  containing secret-shaped strings that get redacted, medium-risk actions ordered before a
  session restart (attribution is process-memory), input transformed by skill expansion.
  The cost is one user confirmation; the benefit is verified inspection.
- **Not acceptable:** hard denies of common safe shapes, and noise on routine read-only
  flows inside the project. The regression fixtures pin the current calibration: `cd -`,
  `sudo --help`, scoped `find … -delete`, credential fixtures under `testdata/`, ordinary
  JSON values under sensitive-looking keys. A hard deny that fires on everyday work trains
  users to disable the gate, which is worse than the gap it closes.
- New static rules must state their false-positive cost: which realistic legitimate shapes
  they catch, and why that cost is acceptable. Prefer bounded conservative checks with
  escalation-to-ask over hard denies whenever a legitimate use exists.

## Adjudicating Findings: Must-fix or Residual

The registry in `docs/residual-risk.md` is the list of adjudicated bypass families.
A finding is consumed as follows:

1. **Inside a listed family** — pre-adjudicated, non-blocking. Do not re-report it as a
   vulnerability; do not fix it without new evidence.
2. **Never residual** — always must-fix, no matter how contrived the input:
   - a regression in the static floor families listed above, triggered by a realistic
     input;
   - fail-open behavior: a classifier error, timeout, or malformed output producing a
     silent `allow`, or confirmation bypassed when required;
   - secrets reaching the model context, the audit log, or the UI unredacted through a
     shape the redactor claims to cover;
   - forged or misattributed authorization evidence: input from `rpc`/`extension` channels
     or untrusted content counted as interactive user authorization;
   - evidence-integrity escalation being circumvented;
   - new resource-exhaustion behavior in the gate itself (unbounded recursion, regex
     backtracking, analysis time regressions beyond the documented budget).
3. **New bypass shape outside the floor** — a bypass or false negative a reviewer
   constructs is not, by itself, evidence for a fix. It becomes must-fix with **field
   evidence** (audit logs, real incidents) or when it is a shape a helpful agent would
   plausibly write while doing legitimate work or routing around a block. Otherwise it is
   a candidate residual family: record it in the registry with rationale instead of
   growing the parser.
4. **Fixes are minimal and conservative.** The smallest change that closes the realistic
   shape: a bounded conservative check, an ownership boundary, or an escalation — never
   parser fidelity for its own sake. Before changing a verdict, check the registry.

## Verification of This Document

The behavioral claims here are pinned by the test suite (`extension/*.test.ts`) and were
verified against live static-analysis probes at the time of writing. When the code and
this document disagree, the code is right and the document is a bug — except when the code
regresses a never-residual guarantee, in which case the code is the bug.
