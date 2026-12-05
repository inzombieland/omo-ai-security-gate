import type { ExtensionAPI } from "@code-yeongyu/senpi";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import { textFromContent, type UserEvidenceEntry } from "./core.ts";
import { gateDisabled, registerGate } from "./gate.ts";

// RPC and extension channels do not say WHO sent input. The input event knows,
// but sees pre-expansion text; input_disposition plus message_start correlate the
// same input lifecycle with the exact user message object that entered the turn.
// Once the session manager has persisted that object, trust moves to its entry id:
// branch entries may be materialized copies, and text equality proves nothing.
// Capped so a long-lived process cannot grow memory without bound.
const RPC_USER_INPUTS_CAP = 500;
type TrustedRpcInputs = { pendingMessages: object[]; entryIds: Set<string> };
type PendingRpcInput = {
	source: string;
	attribution: unknown;
	queued: boolean;
	text: string;
	preQueuedMessages: object[];
	preQueuedOverflow: boolean;
};
const trustedRpcInputsBySession = new Map<string, TrustedRpcInputs>();
const pendingInputsBySession = new Map<string, Map<string, PendingRpcInput>>();
const startedInputIdBySession = new Map<string, string>();
let processFallbackKey: string | undefined;

function dropStartedInput(key: string, inputId: string | undefined = startedInputIdBySession.get(key)) {
	if (!inputId) return undefined;
	const record = pendingInputsBySession.get(key)?.get(inputId);
	startedInputIdBySession.delete(key);
	pendingInputsBySession.get(key)?.delete(inputId);
	return record;
}

function inputSessionKey(ctx: any): string {
	const sessionId = typeof ctx?.sessionManager?.getSessionId === "function" ? ctx.sessionManager.getSessionId() : undefined;
	if (typeof sessionId === "string" && sessionId) return sessionId;
	if (!processFallbackKey) processFallbackKey = randomUUID();
	return processFallbackKey;
}

function trustedRpcInputsState(key: string, create = false): TrustedRpcInputs | undefined {
	let state = trustedRpcInputsBySession.get(key);
	if (!state && create) {
		state = { pendingMessages: [], entryIds: new Set() };
		trustedRpcInputsBySession.set(key, state);
	}
	return state;
}

function addTrustedEntryId(state: TrustedRpcInputs, entryId: string) {
	if (state.entryIds.has(entryId)) return;
	state.entryIds.add(entryId);
	if (state.entryIds.size > RPC_USER_INPUTS_CAP) {
		const oldest = state.entryIds.values().next().value;
		if (oldest) state.entryIds.delete(oldest);
	}
}

function rememberTrustedRpcUserMessage(ctx: any, message: unknown) {
	if (!message || typeof message !== "object") return;
	const state = trustedRpcInputsState(inputSessionKey(ctx), true)!;
	if (state.pendingMessages.includes(message)) return;
	if (state.pendingMessages.length >= RPC_USER_INPUTS_CAP) state.pendingMessages.shift();
	state.pendingMessages.push(message);
}

function inputTextMatchesMessage(record: { text: string }, message: unknown): boolean {
	const delivered = textFromContent((message as { content?: unknown } | null)?.content).trim();
	return delivered.length > 0 && delivered === record.text.trim();
}

function attributeInputMessage(ctx: any, message: unknown, record: { source: string; attribution: unknown } | undefined) {
	if (record?.attribution !== "user" || (record.source !== "rpc" && record.source !== "extension")) return;
	const content = (message as { content?: unknown } | null)?.content;
	const text = textFromContent(content).trim();
	if (!text) return;
	rememberTrustedRpcUserMessage(ctx, message);
}

function refreshTrustedRpcEntries(ctx: any, state: TrustedRpcInputs) {
	const sessionManager = ctx.sessionManager;
	if (typeof sessionManager?.getMessageEntryPosition !== "function") return;
	const unresolved: object[] = [];
	for (const message of state.pendingMessages) {
		let entryId: string | undefined;
		try {
			const position = sessionManager.getMessageEntryPosition(message) as { entryId?: unknown } | undefined;
			if (typeof position?.entryId === "string") entryId = position.entryId;
		} catch {
			// A host that cannot resolve positions keeps only the exact-object fallback below.
		}
		if (entryId) addTrustedEntryId(state, entryId);
		else unresolved.push(message);
	}
	state.pendingMessages = unresolved;
}

function userEntryMatcherFor(ctx: any): ((entry: UserEvidenceEntry) => boolean) | undefined {
	const state = trustedRpcInputsState(inputSessionKey(ctx));
	if (!state) return undefined;
	refreshTrustedRpcEntries(ctx, state);
	return (entry) => {
		if (entry.inputSource === "interactive") return true;
		if (entry.inputSource !== "rpc" && entry.inputSource !== "extension") return false;
		if (typeof entry.id === "string" && state.entryIds.has(entry.id)) return true;
		const message = entry.message;
		return typeof message === "object" && message !== null && state.pendingMessages.includes(message);
	};
}

export default function (pi: ExtensionAPI) {
	if (gateDisabled("OMO")) return;

	pi.on("input", (event: { inputId?: unknown; attribution?: unknown; source?: unknown; text?: unknown }, ctx: any) => {
		if (typeof event.source !== "string") return undefined;
		const key = inputSessionKey(ctx);
		if (typeof event.inputId === "string") {
			const pending = pendingInputsBySession.get(key) ?? new Map<string, PendingRpcInput>();
			if (!pending.has(event.inputId) && pending.size < RPC_USER_INPUTS_CAP) {
				pending.set(event.inputId, { source: event.source, attribution: event.attribution, queued: false, text: typeof event.text === "string" ? event.text : "", preQueuedMessages: [], preQueuedOverflow: false });
				pendingInputsBySession.set(key, pending);
			}
			return undefined;
		}
		// Hosts without input ids cannot prove which transcript entry an input became;
		// failing closed is safer than text matching across branches.
		return undefined;
	});

	pi.on("input_disposition", (event: { inputId?: unknown; disposition?: unknown }, ctx: any) => {
		if (typeof event.inputId !== "string") return undefined;
		const key = inputSessionKey(ctx);
		const pending = pendingInputsBySession.get(key);
		if (!pending?.has(event.inputId)) return undefined;
		if (event.disposition === "handled" || event.disposition === "rejected") {
			pending.delete(event.inputId);
			return undefined;
		}
		const record = pending.get(event.inputId)!;
		if (event.disposition === "queued") {
			record.queued = true;
			return undefined;
		}
		if (event.disposition !== "started") return undefined;
		const previous = startedInputIdBySession.get(key);
		if (previous && previous !== event.inputId) dropStartedInput(key, previous);
		if (record.preQueuedMessages.length > 0 || record.preQueuedOverflow) {
			// A user message_start already arrived for this input before its queued lifecycle
			// finished: the message was delivered into a turn, so nothing follows `started`.
			// Correlate the captured message now; several candidates prove nothing and are dropped.
			pending.delete(event.inputId);
			if (record.preQueuedMessages.length === 1 && !record.preQueuedOverflow) {
				attributeInputMessage(ctx, record.preQueuedMessages[0], record);
			}
			return undefined;
		}
		// senpi emits `started` for a queued input immediately before the message_start that
		// delivers it into the turn (senpi#4482), so the message is still ahead: remember the
		// input and let that following message_start correlate it.
		startedInputIdBySession.set(key, event.inputId);
		return undefined;
	});

	pi.on("agent_end", (_event, ctx: any) => {
		const key = inputSessionKey(ctx);
		dropStartedInput(key);
		return undefined;
	});

	pi.on("message_start", (event: { message?: { role?: unknown; content?: unknown } }, ctx: any) => {
		const key = inputSessionKey(ctx);
		if (event.message?.role !== "user") return undefined;
		const inputId = startedInputIdBySession.get(key);
		const record = dropStartedInput(key, inputId);
		if (!inputId) {
			const candidates = [...(pendingInputsBySession.get(key)?.values() ?? [])].filter((pending) => inputTextMatchesMessage(pending, event.message));
			if (candidates.length === 1 && event.message && typeof event.message === "object") {
				const pending = candidates[0];
				if (pending.preQueuedMessages.length < RPC_USER_INPUTS_CAP) pending.preQueuedMessages.push(event.message as object);
				else pending.preQueuedOverflow = true;
			}
			return undefined;
		}
		if (record) {
			const strict = record.text.trim().length > 0 && inputTextMatchesMessage(record, event.message);
			const unverifiable = record.text.trim().length === 0;
			const claimedByOther = [...(pendingInputsBySession.get(key)?.values() ?? [])].some((pending) => inputTextMatchesMessage(pending, event.message));
			if (strict || unverifiable || !claimedByOther) attributeInputMessage(ctx, event.message, record);
		}
		return undefined;
	});

	pi.on("session_shutdown", (event: { reason?: unknown }, ctx: any) => {
		// A reload rebuilds the extension runner while the session itself continues, so its
		// attribution state must survive; every other reason ends or replaces the session.
		if (event.reason === "reload") return undefined;
		const key = inputSessionKey(ctx);
		trustedRpcInputsBySession.delete(key);
		pendingInputsBySession.delete(key);
		startedInputIdBySession.delete(key);
		return undefined;
	});

	registerGate(pi, {
		envPrefix: "OMO",
		agentDir: join(homedir(), ".omo", "agent"),
		matcherFor: userEntryMatcherFor,
		authorizationUnavailable: false,
	});
}
