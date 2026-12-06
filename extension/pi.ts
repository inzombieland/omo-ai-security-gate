import { getAgentDir, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { randomUUID } from "node:crypto";
import { textFromContent, type UserEvidenceEntry } from "./core.ts";
import { registerGate } from "./gate.ts";

// pi has no input ids, so attribution is correlation: every user message passes the
// input pipeline exactly once, and the input event's source is set by pi core per
// channel (interactive/rpc/extension) — callers cannot forge it. Inputs are processed
// in FIFO order, so a user message_start matches the oldest pending input with the
// same text; intervening mismatched entries are inputs that died without delivery
// (abort restores them into the editor, handled swallowing, expansion rewriting).
// Only "interactive" earns trust: rpc and extension channels can carry agent-influenced
// content. Trust attaches to the exact message object first and migrates to the entry
// id once the predicate sees them together, because branch materialization may copy
// message objects while entry ids stay stable. Capped so a long-lived process cannot
// grow memory without bound. Every uncertainty fails closed: an unmatched message is
// simply not evidence, which is the behavior pi had before attribution existed.
const PI_INPUT_TRACKING_CAP = 500;
type PendingInput = { source: string; text: string };
type SessionTracking = { queue: PendingInput[]; trustedMessages: object[]; entryIds: Set<string> };
const trackingBySession = new Map<string, SessionTracking>();
let processFallbackKey: string | undefined;

function inputSessionKey(ctx: any): string {
	const sessionId = typeof ctx?.sessionManager?.getSessionId === "function" ? ctx.sessionManager.getSessionId() : undefined;
	if (typeof sessionId === "string" && sessionId) return sessionId;
	if (!processFallbackKey) processFallbackKey = randomUUID();
	return processFallbackKey;
}

function trackingState(key: string, create = false): SessionTracking | undefined {
	let state = trackingBySession.get(key);
	if (!state && create) {
		state = { queue: [], trustedMessages: [], entryIds: new Set() };
		trackingBySession.set(key, state);
	}
	return state;
}

function addTrustedEntryId(state: SessionTracking, entryId: string) {
	if (state.entryIds.has(entryId)) return;
	state.entryIds.add(entryId);
	if (state.entryIds.size > PI_INPUT_TRACKING_CAP) {
		const oldest = state.entryIds.values().next().value;
		if (oldest) state.entryIds.delete(oldest);
	}
}

function rememberTrustedMessage(state: SessionTracking, message: unknown) {
	if (!message || typeof message !== "object") return;
	if (state.trustedMessages.includes(message as object)) return;
	if (state.trustedMessages.length >= PI_INPUT_TRACKING_CAP) state.trustedMessages.shift();
	state.trustedMessages.push(message as object);
}

function userEntryMatcherFor(ctx: any): (entry: UserEvidenceEntry) => boolean {
	const state = trackingState(inputSessionKey(ctx));
	if (!state) return () => false;
	return (entry) => {
		const id = typeof entry.id === "string" ? entry.id : undefined;
		if (id && state.entryIds.has(id)) return true;
		const message = entry.message;
		if (typeof message === "object" && message !== null && state.trustedMessages.includes(message)) {
			if (id) addTrustedEntryId(state, id);
			return true;
		}
		return false;
	};
}

export default function (pi: ExtensionAPI): void {
	pi.on("input", (event: { source?: unknown; text?: unknown }, ctx: any) => {
		if (typeof event.source !== "string" || typeof event.text !== "string") return undefined;
		const state = trackingState(inputSessionKey(ctx), true)!;
		if (state.queue.length >= PI_INPUT_TRACKING_CAP) state.queue.shift();
		state.queue.push({ source: event.source, text: event.text });
		return undefined;
	});

	pi.on("message_start", (event: { message?: { role?: unknown; content?: unknown } }, ctx: any) => {
		if (event.message?.role !== "user") return undefined;
		const state = trackingState(inputSessionKey(ctx));
		if (!state || state.queue.length === 0) return undefined;
		const delivered = textFromContent(event.message.content).trim();
		if (!delivered) return undefined;
		const index = state.queue.findIndex((pending) => pending.text.trim() === delivered);
		if (index === -1) return undefined;
		const matched = state.queue[index];
		state.queue.splice(0, index + 1);
		if (matched.source === "interactive") rememberTrustedMessage(state, event.message);
		return undefined;
	});

	pi.on("session_shutdown", (event: { reason?: unknown }, ctx: any) => {
		// A reload rebuilds the extension runner while the session itself continues, so its
		// attribution state must survive; every other reason ends or replaces the session.
		if (event.reason === "reload") return undefined;
		trackingBySession.delete(inputSessionKey(ctx));
		return undefined;
	});

	registerGate(pi, {
		envPrefix: "PI",
		agentDir: getAgentDir(),
		matcherFor: userEntryMatcherFor,
	});
}
