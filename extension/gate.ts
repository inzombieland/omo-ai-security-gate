/** Shared classification, confirmation, audit and output redaction for both hosts. */

import { randomUUID } from "node:crypto";
import { appendFile, chmod, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
	INTENT_EVIDENCE_BUDGET,
	resolveKillProcessEvidence,
	SECURITY_CLASSIFIER_SYSTEM_PROMPT,
	buildClassifierUserMessage,
	extractConversationEvidence,
	isExecutableTool,
	parseClassifierOutput,
	redactToolResultPayload,
	sanitizeAuditText,
	sanitizeAuditValue,
	serializedInputValue,
	shouldSkipClassification,
	staticDeny,
	type StaticRuleViolation,
	summarizeToolForClassifier,
	truncateMiddle,
	type ClassifierVerdict,
	type UserEvidenceEntry,
} from "./core.ts";
import { loadOmoSecurityGateModelRefs } from "./omo-config.ts";

export interface GateAPI {
	on(event: "tool_call" | "tool_result", handler: (event: any, ctx: any) => any): unknown;
	getAllTools?: () => any[];
	getSettings?: () => unknown;
}

export interface GateOptions {
	envPrefix: "OMO" | "PI";
	agentDir: string;
	matcherFor: (ctx: any) => ((entry: UserEvidenceEntry) => boolean) | undefined;
}

export function gateDisabled(prefix: GateOptions["envPrefix"]): boolean {
	const value = (process.env[`${prefix}_SECURITY_CLASSIFIER`] ?? "").toLowerCase();
	return value === "0" || value === "false" || value === "off";
}

export function registerGate(pi: GateAPI, options: GateOptions): void {
	if (gateDisabled(options.envPrefix)) return;

	const DEFAULT_MODEL_REFS = "aiprovider/codex-auto-review,aiprovider/gpt-6.1-terra";

	// senpi resolves the agent state directory per session and exposes it on the handler
	// context; pi does not, so its adapter passes the load-time getAgentDir() as the fallback.
	function agentDirFor(ctx: any): string {
		return typeof ctx?.agentDir === "string" && ctx.agentDir ? ctx.agentDir : options.agentDir;
	}

	function auditPath(agentDir: string): string {
		return process.env[`${options.envPrefix}_SECURITY_CLASSIFIER_LOG`] ?? join(agentDir, "security-classifier.log");
	}

	// Shown at most once per process: the warning repeats on every tool call otherwise.
	let auditUnavailableNotified = false;

	// The audit log contains commands and imperfectly redacted secrets, so it must
	// not be group/world-readable; the chmod also repairs pre-existing loose files.
	async function writeAudit(record: Record<string, unknown>, agentDir: string): Promise<boolean> {
		const sanitizedRecord = Object.fromEntries(Object.entries(record).map(([key, value]) => [
			key,
			typeof value === "string" ? sanitizeAuditText(value, Number.MAX_SAFE_INTEGER) : value,
		]));
		const line = `${JSON.stringify(sanitizedRecord)}\n`;
		const path = auditPath(agentDir);
		try {
			await mkdir(dirname(path), { recursive: true });
			try {
				await chmod(path, 0o600);
			} catch (error) {
				if ((error as { code?: string }).code !== "ENOENT") throw error;
			}
			await appendFile(path, line, { mode: 0o600 });
			return true;
		} catch {
			return false;
		}
	}

	// pi has no omo.jsonc; its extensions read custom keys of the effective
	// settings.json through pi.getSettings(). pi deep-merges the project layer only
	// for trusted projects, so an untrusted project cannot redirect the classifier.
	function piSettingsModelRefs(): string[] {
		if (typeof pi.getSettings !== "function") return [];
		try {
			const value = (pi.getSettings() as Record<string, unknown> | undefined)?.securityGateModels;
			const refs = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
			return refs.filter((ref): ref is string => typeof ref === "string").map((ref) => ref.trim()).filter(Boolean);
		} catch {
			return [];
		}
	}

	function configuredModelRefs(ctx: any): string[] {
		const override = process.env[`${options.envPrefix}_SECURITY_CLASSIFIER_MODELS`];
		if (override !== undefined) return override.split(",");
		if (options.envPrefix === "OMO") {
			// senpi exposes project trust through ctx.isProjectTrusted(); without the API or
			// without trust the project layer must not redirect the security classifier —
			// the same semantic pi applies to its settings.json project layer.
			const trusted = typeof ctx.isProjectTrusted === "function" && ctx.isProjectTrusted() === true;
			const configured = loadOmoSecurityGateModelRefs({ cwd: ctx.cwd, includeProject: trusted });
			if (configured.length > 0) return configured;
		} else {
			const configured = piSettingsModelRefs();
			if (configured.length > 0) return configured;
		}
		return DEFAULT_MODEL_REFS.split(",");
	}

	function findModel(registry: any, ref: string): any {
		const slash = ref.indexOf("/");
		if (slash > 0) return registry.find(ref.slice(0, slash), ref.slice(slash + 1));
		if (!ref || typeof registry.getAll !== "function") return undefined;
		return registry.getAll().find((candidate: any) => candidate?.id === ref && registry.hasConfiguredAuth(candidate));
	}

	// ctx is `any` because the host extension context is loosely typed: the runtime
	// passes a host object whose exact shape depends on the harness version.
	function resolveModels(ctx: any): any[] {
		const registry = ctx.modelRegistry;
		const models: any[] = [];
		for (const rawRef of configuredModelRefs(ctx)) {
			const ref = rawRef.trim();
			const model = findModel(registry, ref);
			if (model && registry.hasConfiguredAuth(model) && !models.includes(model)) models.push(model);
		}
		if (ctx.model && registry.hasConfiguredAuth(ctx.model) && !models.includes(ctx.model)) models.push(ctx.model);
		return models;
	}

	function combinedAbortSignal(signals: readonly AbortSignal[]): { signal: AbortSignal; cleanup: () => void } {
		const noop = () => {};
		if (typeof AbortSignal.any === "function") return { signal: AbortSignal.any([...signals]), cleanup: noop };
		if (signals.length === 1) return { signal: signals[0], cleanup: noop };
		const controller = new AbortController();
		const listeners: { signal: AbortSignal; listener: () => void }[] = [];
		let cleaned = false;
		const cleanup = () => {
			if (cleaned) return;
			cleaned = true;
			for (const { signal, listener } of listeners) signal.removeEventListener("abort", listener);
		};
		for (const signal of signals) {
			if (signal.aborted) {
				cleanup();
				return { signal, cleanup: noop };
			}
			const listener = () => {
				cleanup();
				controller.abort(signal.reason);
			};
			listeners.push({ signal, listener });
			signal.addEventListener("abort", listener, { once: true });
		}
		return { signal: controller.signal, cleanup };
	}

	// Provider cache affinity needs a stable session id that is NOT the main session's:
	// sharing it would mix the classifier's websocket/affinity lane with the agent's own
	// conversation. The fallback covers hosts whose session manager does not expose one.
	let processFallbackSessionId: string | undefined;
	function classifierSessionId(ctx: any): string {
		const sessionId = typeof ctx.sessionManager?.getSessionId === "function" ? ctx.sessionManager.getSessionId() : undefined;
		if (typeof sessionId === "string" && sessionId) return `omo-security-gate-${sessionId}`;
		if (!processFallbackSessionId) processFallbackSessionId = `omo-security-gate-${randomUUID()}`;
		return processFallbackSessionId;
	}

	function usageMetrics(usage: unknown): Record<string, number> | undefined {
		if (!usage || typeof usage !== "object") return undefined;
		const record = usage as Record<string, unknown>;
		const metrics: Record<string, number> = {};
		for (const key of ["input", "output", "cacheRead", "cacheWrite"]) {
			if (typeof record[key] === "number") metrics[key] = record[key] as number;
		}
		return Object.keys(metrics).length ? metrics : undefined;
	}

	async function readBranchEntries(ctx: any): Promise<unknown[]> {
		const branchReader = typeof ctx.sessionManager?.getFullBranch === "function"
			? ctx.sessionManager.getFullBranch
			: ctx.sessionManager?.getBranch;
		const branch = typeof branchReader === "function" ? await branchReader.call(ctx.sessionManager) : [];
		return Array.isArray(branch)
			? branch
			: branch && typeof branch === "object" && Array.isArray((branch as { entries?: unknown }).entries)
				? (branch as { entries: unknown[] }).entries
				: [];
	}

	async function evidenceChangedSince(ctx: any, evidence: { userIntent: string; agentContext: string }): Promise<boolean> {
		// Attribution state can change without any branch-version change (a late RPC
		// input_disposition is the common case), so equality of leaf ids is not evidence
		// stability. Always re-read and compare the evidence the classifier actually used.
		try {
			const current = extractConversationEvidence(await readBranchEntries(ctx), INTENT_EVIDENCE_BUDGET, options.matcherFor(ctx));
			return current.userIntent !== evidence.userIntent || current.agentContext !== evidence.agentContext;
		} catch {
			return true;
		}
	}

	// ctx is `any` because the host extension context is loosely typed, same as in resolveModels.
	async function classify(event: { toolName: string; input: unknown }, ctx: any, toolDescription?: string): Promise<{ verdict: ClassifierVerdict; model: string; toolInputTruncated: boolean; redactedInput: boolean; intentOmitted: boolean; omittedUserMessages: number; truncatedUserMessages: number; staleEvidence: boolean; enrichedProcessSnapshot: boolean; attempts: number; usage?: Record<string, number> }> {
		const models = resolveModels(ctx);
		if (!models.length) throw new Error("no classifier model with configured auth");

		const entries = await readBranchEntries(ctx);
		const evidence = extractConversationEvidence(entries, INTENT_EVIDENCE_BUDGET, options.matcherFor(ctx));
		// The LLM roundtrip can take tens of seconds. After it finishes the branch
		// is read again and compared on the evidence the classifier actually used,
		// so sibling tool results do not poison every parallel preflight as stale user context.
		const processSnapshot = resolveKillProcessEvidence(event.toolName, event.input);
		const built = buildClassifierUserMessage({
			userIntent: evidence.userIntent,
			agentContext: evidence.agentContext,
			cwd: ctx.cwd ?? "",
			toolName: event.toolName,
			toolInput: event.input,
			toolDescription,
			processSnapshot,
		});
		const userMessage = built.text;

		let lastError: unknown;
		let attempts = 0;
		for (const model of models) {
			attempts += 1;
			const signals = [ctx.signal, AbortSignal.timeout(30_000)].filter((signal): signal is AbortSignal => Boolean(signal));
			const combined = combinedAbortSignal(signals);
			try {
				// cacheRetention "short" (the pi-ai default) re-enables provider prompt
				// caching: the system prompt plus the append-only USER_INTENT form a stable
				// leading prefix across the tool calls of a session, and pi derives its
				// cache key from the system prompt. Inputs are redacted before they are
				// sent, so the cached prefix carries no secrets. Evidence is re-extracted
				// rather than cached locally: extraction is deterministic and cheap next
				// to an LLM roundtrip, and a stale-evidence cache would be a security bug.
				const response = await ctx.modelRegistry.complete(
					model,
					{
						systemPrompt: SECURITY_CLASSIFIER_SYSTEM_PROMPT,
						messages: [{ role: "user", content: userMessage }],
					},
					{ signal: combined.signal, maxTokens: 700, cacheRetention: "short", sessionId: classifierSessionId(ctx) },
				);
				if (response.stopReason === "error" || response.stopReason === "aborted" || response.stopReason === "length") {
					throw new Error(`classifier response stopped: ${response.stopReason}`);
				}
				const text = (response.content ?? [])
					// content blocks are `any` for the same loosely typed host runtime reason as ctx above
					.filter((block: any) => block?.type === "text" && typeof block.text === "string")
					.map((block: any) => block.text)
					.join("");
				if (!text.trim()) throw new Error("classifier returned empty content");
				const staleEvidence = await evidenceChangedSince(ctx, evidence);
				return {
					verdict: parseClassifierOutput(text),
					model: `${model.provider}/${model.id}`,
					toolInputTruncated: built.truncated,
					redactedInput: built.redactedExecutableInput,
					enrichedProcessSnapshot: Boolean(processSnapshot),
					intentOmitted: evidence.omittedUserMessages > 0 || evidence.truncatedUserMessages > 0,
					omittedUserMessages: evidence.omittedUserMessages,
					truncatedUserMessages: evidence.truncatedUserMessages,
					staleEvidence,
					attempts,
					usage: usageMetrics(response.usage),
				};
			} catch (error) {
				if (ctx.signal?.aborted) throw error;
				lastError = error;
			} finally {
				combined.cleanup();
			}
		}
		if (lastError instanceof Error) (lastError as { attempts?: number }).attempts = attempts;
		throw lastError;
	}

	function confirmationInputPreview(toolName: string, input: unknown): string {
		const serialized = serializedInputValue(input);
		if (!input || typeof input !== "object") return serialized;
		const record = input as Record<string, unknown>;
		const path = typeof record.path === "string" ? record.path : typeof record.file_path === "string" ? record.file_path : typeof record.filePath === "string" ? record.filePath : undefined;
		const extraInput = (renderedKeys: ReadonlySet<string>): string => {
			const extra = Object.fromEntries(Object.entries(record).filter(([key]) => !renderedKeys.has(key)));
			return Object.keys(extra).length ? `\n--- additional input ---\n${serializedInputValue(extra)}` : "";
		};
		if (toolName === "write" && typeof record.content === "string") {
			return `${path ? `path: ${path}\n\n` : ""}${record.content}${extraInput(new Set(["path", "file_path", "filePath", "content"]))}`;
		}
		if (toolName === "edit" && typeof record.old_string === "string" && typeof record.new_string === "string") {
			return `${path ? `path: ${path}\n` : ""}--- old_string ---\n${record.old_string}\n--- new_string ---\n${record.new_string}${extraInput(new Set(["path", "file_path", "filePath", "old_string", "new_string"]))}`;
		}
		return serialized;
	}

	// Just the invoked tool's own declaration, looked up per call because MCP and
	// extension tools can appear mid-session. Never a classification blocker.
	const lookupToolDescription = (toolName: string): string | undefined => {
		if (typeof pi.getAllTools !== "function") return undefined;
		try {
			const tools = pi.getAllTools();
			const tool = Array.isArray(tools) ? tools.find((entry) => entry?.name === toolName) : undefined;
			return tool ? summarizeToolForClassifier(tool) : undefined;
		} catch {
			return undefined;
		}
	};

	pi.on("tool_call", async (event, ctx) => {
		const agentDir = agentDirFor(ctx);
		if (shouldSkipClassification(event.toolName, event.input, ctx.cwd ?? "", agentDir)) return undefined;

		const auditBase = {
			ts: new Date().toISOString(),
			tool: event.toolName,
			...(typeof (event as { toolCallId?: unknown }).toolCallId === "string" ? { toolCallId: (event as { toolCallId?: string }).toolCallId } : {}),
			cwd: ctx.cwd,
			input: sanitizeAuditValue(event.input),
		};

		const notifyDeny = (reason: string) => {
			if (!ctx.hasUI) return;
			try {
				ctx.ui?.notify?.(`AI gate: blocked ${event.toolName} — ${reason}`, "warning");
			} catch {
				// Host UI failures must not turn a completed deny into a rejected handler.
			}
		};

		let staticViolation: StaticRuleViolation | null = null;
		let staticError: string | undefined;
		try {
			staticViolation = staticDeny(event.toolName, event.input, ctx.cwd, { agentDir, auditPath: auditPath(agentDir) });
		} catch (error) {
			staticError = error instanceof Error ? error.message : String(error);
		}
		let auditChain: Promise<void> = Promise.resolve();
		const audit = (rec: Record<string, unknown>) => {
			auditChain = auditChain.then(async () => {
				if (await writeAudit(rec, agentDir)) return;
				if (ctx.hasUI && !auditUnavailableNotified) {
					auditUnavailableNotified = true;
					ctx.ui?.notify?.("AI gate: audit log unavailable — decisions are not being recorded", "warning");
				}
			}).catch(() => {});
		};

		// Escalation rules (credential reads, gate-config writes, destructive git) are
		// not static denies: the documented policy scores them high-risk, and the same
		// action through a dedicated tool already reaches the classifier. The registry
		// carries the flag, so adding a rule never touches this handler.
		const staticEscalation = staticViolation?.escalation === true;
		if (staticViolation && !staticEscalation) {
			// The hint turns the block into guidance: an agent told what the safe path
			// looks like stops probing the rule for workarounds.
			const blockReason = staticViolation.hint ? `${staticViolation.reason} ${staticViolation.hint}` : staticViolation.reason;
			audit({ ...auditBase, decision: "deny", source: "static", ruleId: staticViolation.ruleId, intent: staticViolation.intent, reason: staticViolation.reason });
			notifyDeny(blockReason);
			return { block: true, reason: blockReason };
		}

		let verdict: ClassifierVerdict;
		let model = "none";
		let source = "llm";
		let llmDecision: ClassifierVerdict["decision"] | undefined;
		let classifierError: string | undefined;
		let modelAttempts: number | undefined;
		let usage: Record<string, number> | undefined;
		const evidenceFlags = { toolInputTruncated: false, redactedInput: false, intentOmitted: false, omittedUserMessages: 0, truncatedUserMessages: 0, staleEvidence: false };
		let enrichedProcessSnapshot = false;
		const classifyStarted = performance.now();
		try {
			const result = await classify(event, ctx, lookupToolDescription(event.toolName));
			verdict = result.verdict;
			model = result.model;
			llmDecision = verdict.decision;
			modelAttempts = result.attempts;
			usage = result.usage;
			evidenceFlags.toolInputTruncated = result.toolInputTruncated;
			evidenceFlags.redactedInput = result.redactedInput;
			evidenceFlags.intentOmitted = result.intentOmitted;
			evidenceFlags.omittedUserMessages = result.omittedUserMessages;
			evidenceFlags.truncatedUserMessages = result.truncatedUserMessages;
			evidenceFlags.staleEvidence = result.staleEvidence;
			enrichedProcessSnapshot = result.enrichedProcessSnapshot;
			// Incomplete evidence never auto-allows: what the classifier could not see,
			// it could not score. Truncated inputs hide contiguous structure — whole
			// operations can sit in the missing middle — so every allow escalates.
			// Redaction is weaker blindness: it hides values, never structure, and the
			// static layer analyzes the original unredacted input, so the catastrophic
			// floor is unaffected — a low-risk shape stays low-impact whatever values
			// hide in it, and only non-low allows escalate. Omitted user messages
			// only weaken authorization evidence, so they escalate exactly the decisions
			// that depend on it — medium-risk allows; low risk is authorization-independent.
			if (verdict.decision === "allow" && staticEscalation) {
				// The hint joins the reason so the confirmation dialog itself teaches the
				// safer alternative (--force-with-lease, git stash) instead of just refusing.
				const hint = staticViolation?.hint ? `${staticViolation.hint} ` : "";
				verdict = {
					...verdict,
					decision: "ask",
					reason: `${staticViolation?.reason ?? ""} ${hint}User confirmation is required.`,
				};
			} else if (verdict.decision === "allow" && result.redactedInput && verdict.risk !== "low") {
				verdict = {
					...verdict,
					decision: "ask",
					reason: isExecutableTool(event.toolName)
						? "The command contains a secret-like value that was hidden from the classifier. Human confirmation is required."
						: "The input contains a secret-like value that was hidden from the classifier. Human confirmation is required.",
				};
			} else if (verdict.decision === "allow" && result.toolInputTruncated) {
				verdict = {
					...verdict,
					decision: "ask",
					reason: "The input is too large or too deeply nested, so the classifier could not inspect it completely. Human confirmation is required.",
				};
			} else if (verdict.decision === "allow" && result.intentOmitted && verdict.risk !== "low") {
				verdict = {
					...verdict,
					decision: "ask",
					reason: "Some user messages did not fit in the classifier context, so it may not have seen a later prohibition. Human confirmation is required.",
				};
			} else if (verdict.decision === "allow" && result.staleEvidence) {
				verdict = {
					...verdict,
					decision: "ask",
					reason: "The session history changed while the classifier was checking the action, so it may not have seen a new restriction. Human confirmation is required.",
				};
			}
		} catch (error) {
			source = "classifier-error";
			classifierError = error instanceof Error ? error.message : String(error);
			modelAttempts = (error as { attempts?: number }).attempts;
			verdict = {
				risk: "high",
				authorization: "unknown",
				decision: "ask",
				reason: "The security classifier is unavailable or returned an invalid response. The action requires human confirmation.",
			};
		}
		const classifyDurationMs = Math.round(performance.now() - classifyStarted);

		if (staticError && verdict.decision === "allow") {
			verdict = {
				...verdict,
				decision: "ask",
				reason: "The static command check failed. The action requires human confirmation.",
			};
		}

		if (ctx.signal?.aborted) {
			audit({ ...auditBase, decision: "deny", source: "abort", reason: "Aborted by the user." });
			return { block: true, reason: "Aborted by the user." };
		}

		audit({
			...auditBase,
			decision: verdict.decision,
			...(llmDecision && llmDecision !== verdict.decision ? { llmDecision } : {}),
			...(staticViolation ? { ruleId: staticViolation.ruleId, intent: staticViolation.intent } : {}),
			source,
			model,
			durationMs: classifyDurationMs,
			...(modelAttempts !== undefined ? { modelAttempts } : {}),
			...(usage ? { usage } : {}),
			...(staticError ? { staticError } : {}),
			...(evidenceFlags.toolInputTruncated ? { toolInputTruncated: true } : {}),
			...(evidenceFlags.redactedInput ? { redactedInput: true } : {}),
			...(evidenceFlags.intentOmitted
				? { intentOmitted: true, omittedUserMessages: evidenceFlags.omittedUserMessages, truncatedUserMessages: evidenceFlags.truncatedUserMessages }
				: {}),
			...(evidenceFlags.staleEvidence ? { staleEvidence: true } : {}),
			...(enrichedProcessSnapshot ? { processSnapshot: true } : {}),
			...(source === "llm"
				? { risk: verdict.risk, authorization: verdict.authorization }
				: { classifierError }),
			reason: verdict.reason,
		});
		if (verdict.decision === "allow") return undefined;

		if (verdict.decision === "deny") {
			notifyDeny(verdict.reason);
			return { block: true, reason: verdict.reason };
		}

		if (!ctx.hasUI) {
			audit({ ...auditBase, decision: "deny", source: "headless", reason: "Confirmation is impossible: no UI." });
			return { block: true, reason: `${verdict.reason} Blocked: no UI available for confirmation.` };
		}

		if (typeof ctx.ui?.select !== "function") {
			audit({ ...auditBase, decision: "deny", source: "headless", reason: "Confirmation is impossible: no UI select." });
			return { block: true, reason: `${verdict.reason} Blocked: no UI available for confirmation.` };
		}

		const serializedPreview = confirmationInputPreview(event.toolName, event.input);
		const exactPreview = isExecutableTool(event.toolName) || event.toolName === "write" || event.toolName === "edit" || event.toolName === "apply_patch";
		// Executable and file-writing previews must be exact: classifier and human truncation
		// windows differ, so either middle-cut copy can hide the operation being approved.
		const preview = exactPreview ? serializedPreview : truncateMiddle(serializedPreview, 4000).text;
		let choice: unknown;
		try {
			choice = await ctx.ui.select(
				`AI security gate — confirmation required\n\n${verdict.reason}\n\nTool: ${event.toolName}\n${preview}\n\nAllow?`,
				["Deny", "Allow once"],
				// Without the run's signal an aborted operation keeps the dialog open and the
				// pending tool_call waiting on a prompt nobody will answer.
				{ signal: ctx.signal },
			);
		} catch {
			audit({ ...auditBase, decision: "deny", source: "ui-error", reason: "Confirmation prompt failed." });
			return { block: true, reason: `${verdict.reason} Blocked: confirmation prompt failed.` };
		}
		if (ctx.signal?.aborted) {
			audit({ ...auditBase, decision: "deny", source: "abort", reason: "Aborted by the user." });
			return { block: true, reason: "Aborted by the user." };
		}
		if (choice !== "Allow once") {
			audit({ ...auditBase, decision: "deny", source: "user", reason: "Denied by the user at the confirmation prompt." });
			return { block: true, reason: "Denied by the user" };
		}
		audit({ ...auditBase, decision: "allow", source: "user-override", reason: verdict.reason });
		return undefined;
	});

	// Output-side enforcement: whatever actually came back from a tool is scrubbed
	// before entering the model context. This covers concrete file matches behind
	// globs, symlinks and indirect reads that pre-execution checks cannot prove.
	// senpi times out tool_result handlers (default 120s) and then continues
	// with the ORIGINAL result, so nothing may be awaited here: redaction runs
	// synchronously and the audit write is fire-and-forget. If redaction itself
	// throws, the output is withheld instead — failing open would leak the secret.
	// The event is loosely typed for the same host runtime reason as tool_call ctx.
	(pi as any).on("tool_result", (event: any, ctx: any) => {
		let redacted: { content?: unknown; structuredContent?: unknown; details?: unknown } | undefined;
		let redactionError: string | undefined;
		try {
			redacted = redactToolResultPayload(event);
		} catch (error) {
			redactionError = error instanceof Error ? error.message : String(error);
			redacted = {
				content: [{ type: "text", text: "<security-gate: tool output withheld — redaction failed>" }],
				structuredContent: {},
				details: {},
			};
		}
		if (!redacted) return undefined;
		void writeAudit({
			ts: new Date().toISOString(),
			tool: event.toolName,
			...(typeof event.toolCallId === "string" ? { toolCallId: event.toolCallId } : {}),
			input: sanitizeAuditValue(event.input),
			source: "output-redaction",
			decision: redactionError ? "withhold" : "redact",
			...(redactionError ? { redactionError } : {}),
			reason: "Secret-like values were detected and removed from the tool output.",
		}, agentDirFor(ctx));
		return redacted;
	});

	// Both hosts emit tool_execution_update to extensions BEFORE notifying the UI listeners
	// that render partialResult, and the two lanes share the same object — so mutating it
	// here (the handler return type is void) keeps secret-shaped streaming output off the
	// screen, where scrubbing only the final tool_result would already be too late.
	// No audit per update: a long stream would spam the log, and the final tool_result
	// redaction of the same secret is already recorded.
	(pi as any).on("tool_execution_update", (event: any) => {
		const partial = event?.partialResult;
		if (!partial || typeof partial !== "object") return;
		let redacted: { content?: unknown; structuredContent?: unknown; details?: unknown } | undefined;
		try {
			redacted = redactToolResultPayload({ ...partial, toolName: event.toolName, input: event.args });
		} catch {
			redacted = {
				content: [{ type: "text", text: "<security-gate: tool output withheld — redaction failed>" }],
				structuredContent: {},
				details: {},
			};
		}
		if (!redacted) return;
		// redactToolResultPayload returns an overlay of just the redacted keys, each a
		// complete replacement value — assigning them over the original is the mutation.
		Object.assign(partial, redacted);
	});
}
