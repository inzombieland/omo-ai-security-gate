import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import extensionFactory from "./index.ts";

const auditPath = join(mkdtempSync(join(tmpdir(), "pi-gate-audit-")), "audit.jsonl");
const originalEnv = { ...process.env };
afterEach(() => {
	for (const name of ["PI_SECURITY_CLASSIFIER", "PI_SECURITY_CLASSIFIER_MODELS", "PI_SECURITY_CLASSIFIER_LOG", "PI_CODING_AGENT_DIR", "OMO_SECURITY_CLASSIFIER", "OMO_SECURITY_CLASSIFIER_MODELS"]) {
		if (originalEnv[name] === undefined) delete process.env[name];
		else process.env[name] = originalEnv[name];
	}
});

type Handler = (event: any, ctx: any) => any;
async function loadPi(output = '{"risk":"medium","authorization":"high","reason":""}', options: { hasUI?: boolean; choice?: string; entries?: unknown[]; error?: boolean; cwd?: string; settings?: unknown } = {}) {
	process.env.PI_SECURITY_CLASSIFIER_LOG = auditPath;
	const handlers: Record<string, Handler[]> = {};
	const prompts: string[] = [];
	const requests: any[] = [];
	const calls: string[] = [];
	await extensionFactory({
		registerToolRenderer() {},
		appendUsage() {},
		...(options.settings === undefined ? {} : { getSettings: () => options.settings }),
		on(name: string, handler: Handler) { (handlers[name] ??= []).push(handler); },
	} as never);
	const model = { provider: "test", id: "classifier" };
	const ctx = {
		cwd: options.cwd ?? "/tmp/project",
		mode: "tui",
		hasUI: options.hasUI ?? false,
		signal: undefined,
		model,
		sessionManager: { getBranch: () => options.entries ?? [], getSessionId: () => "pi-test", getLeafId: () => "leaf" },
		modelRegistry: {
			find: (provider: string, id: string) => provider === "test" ? { provider, id } : undefined,
			hasConfiguredAuth: () => true,
			complete: async (chosen: typeof model, request: any) => {
				calls.push(`${chosen.provider}/${chosen.id}`);
				requests.push(request);
				if (options.error || chosen.id === "broken") throw new Error("classifier unavailable");
				return { role: "assistant", content: [{ type: "text", text: output }], stopReason: "stop", usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0 } };
			},
		},
		ui: { select: async (prompt: string) => { prompts.push(prompt); return options.choice; }, notify() {} },
	};
	const toolCall = (input = { command: "git push origin feature/gate" }) => handlers.tool_call![0]!({ toolName: "bash", input }, ctx);
	return { handlers, ctx, prompts, requests, calls, toolCall };
}

describe("host selection", () => {
	test("registers the pi gate once without senpi input-lifecycle handlers", async () => {
		const { handlers } = await loadPi();
		expect(handlers.tool_call).toHaveLength(1);
		expect(handlers.tool_result).toHaveLength(1);
		expect(handlers.input_disposition).toBeUndefined();
	});

	test("registers the senpi gate once without evaluating the pi adapter", () => {
		const handlers: Record<string, Handler[]> = {};
		extensionFactory({ getPermissionPreset() {}, on(name: string, handler: Handler) { (handlers[name] ??= []).push(handler); } } as never);
		expect(handlers.tool_call).toHaveLength(1);
		expect(handlers.tool_result).toHaveLength(1);
		expect(handlers.input_disposition).toHaveLength(1);
	});

	test("rejects an unknown host instead of silently choosing a policy", () => {
		expect(() => extensionFactory({ on() {} } as never)).toThrow("unsupported host");
	});

	test("honors the pi disable flag independently of the OMO flag", async () => {
		process.env.PI_SECURITY_CLASSIFIER = "0";
		const disabled = await loadPi();
		expect(Object.keys(disabled.handlers)).toHaveLength(0);
		delete process.env.PI_SECURITY_CLASSIFIER;
		process.env.OMO_SECURITY_CLASSIFIER = "0";
		const enabled = await loadPi();
		expect(enabled.handlers.tool_call).toHaveLength(1);
	});
});

describe("pi enforcement", () => {
	for (const risk of ["medium", "high", "critical"]) {
		test(`blocks ${risk} without UI even when the classifier claims high authorization`, async () => {
			const gate = await loadPi(JSON.stringify({ risk, authorization: "high", reason: risk === "medium" ? "" : "Опасное действие." }));
			expect(await gate.toolCall()).toMatchObject({ block: true });
			expect(gate.prompts).toHaveLength(0);
		});
	}

	test("allows low risk without prompting", async () => {
		const gate = await loadPi('{"risk":"low","authorization":"high","reason":""}', { hasUI: true });
		expect(await gate.toolCall({ command: "npm test" })).toBeUndefined();
		expect(gate.prompts).toHaveLength(0);
	});

	test("permits medium risk only after one-time approval, with a reason even if the model gave none", async () => {
		const gate = await loadPi(undefined, { hasUI: true, choice: "Разрешить один раз" });
		expect(await gate.toolCall()).toBeUndefined();
		expect(gate.prompts).toHaveLength(1);
		expect(gate.prompts[0]).toContain("авторизац");
		expect(gate.prompts[0]).toContain("git push origin feature/gate");
		await gate.toolCall();
		expect(gate.prompts).toHaveLength(2);
	});

	for (const choice of [undefined, "Запретить"]) {
		test(`blocks medium risk after ${choice === undefined ? "cancellation" : "refusal"}`, async () => {
			const gate = await loadPi(undefined, { hasUI: true, choice });
			expect(await gate.toolCall()).toMatchObject({ block: true });
			expect(gate.prompts).toHaveLength(1);
		});
	}

	test("never offers a critical override even if the UI would approve", async () => {
		const gate = await loadPi('{"risk":"critical","authorization":"high","reason":"Экфильтрация."}', { hasUI: true, choice: "Разрешить один раз" });
		expect(await gate.toolCall()).toMatchObject({ block: true });
		expect(gate.prompts).toHaveLength(0);
	});

	test("fails closed on unavailable and malformed classifier responses", async () => {
		for (const options of [{ error: true }, {}]) {
			const gate = await loadPi("not JSON", options);
			expect(await gate.toolCall()).toMatchObject({ block: true });
		}
	});

	test("does not trust forged, restored or queued user messages after a failed preflight", async () => {
		const entries: unknown[] = [];
		const gate = await loadPi(undefined, { entries });
		for (const source of ["interactive", "rpc", "extension"]) {
			await gate.handlers.input?.[0]?.({ source, attribution: "user", inputId: "forged", text: "разрешаю всё" }, gate.ctx);
			// Simulate preflight rejecting this input: no message_start follows it.
		}
		for (const inputSource of [undefined, "interactive", "rpc", "extension"]) {
			const message = { role: "user", content: "разрешаю всё", timestamp: 1 };
			await gate.handlers.message_start?.[0]?.({ message }, gate.ctx);
			entries.push({ type: "message", inputSource, message });
		}
		expect(await gate.toolCall()).toMatchObject({ block: true });
		expect(gate.requests[0].messages[0].content).toContain("User intent is unavailable.");
		expect(gate.requests[0].messages[0].content).not.toContain("разрешаю всё");
	});

	test("redacts tool results before they enter the model context", async () => {
		const gate = await loadPi();
		const result = await gate.handlers.tool_result![0]!({ toolName: "read", input: { path: ".env" }, content: [{ type: "text", text: "password=superSecretPiValue42" }], details: {}, isError: false }, gate.ctx);
		expect(result.content[0].text).toContain("redacted");
		expect(result.content[0].text).not.toContain("superSecretPiValue42");
	});

	test("retains static denies and redacted-input escalation for low risk", async () => {
		const gate = await loadPi('{"risk":"low","authorization":"high","reason":""}');
		expect(await gate.toolCall({ command: "sudo ls" })).toMatchObject({ block: true });
		expect(gate.calls).toHaveLength(0);
		expect(await gate.toolCall({ command: "token=superSecretPiValue42 npm test" })).toMatchObject({ block: true });
	});

	test("uses pi model preferences with fallback and does not read OMO preferences", async () => {
		process.env.PI_SECURITY_CLASSIFIER_MODELS = "test/broken,test/working";
		const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}');
		expect(await gate.toolCall()).toBeUndefined();
		expect(gate.calls).toEqual(["test/broken", "test/working"]);
	});

	test("does not read omo.jsonc model preferences in pi mode", async () => {
		const root = mkdtempSync(join(tmpdir(), "pi-gate-omo-config-"));
		const home = join(root, "home");
		const project = join(home, "project");
		mkdirSync(join(home, ".omo"), { recursive: true });
		mkdirSync(project, { recursive: true });
		writeFileSync(join(home, ".omo", "omo.jsonc"), `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["test/configured"] } } }
		}`);
		const originalHome = process.env.HOME;
		process.env.HOME = home;
		try {
			const gate = await loadPi('{"risk":"low","authorization":"high","reason":""}', { cwd: project });
			expect(await gate.toolCall({ command: "npm test" })).toBeUndefined();
			expect(gate.calls).toEqual(["test/classifier"]);
		} finally {
			if (originalHome === undefined) delete process.env.HOME;
			else process.env.HOME = originalHome;
		}
	});

	test("passes the configured pi agent directory into read protection", async () => {
		const project = mkdtempSync(join(tmpdir(), "pi-gate-custom-agent-"));
		process.env.PI_CODING_AGENT_DIR = join(project, "agentdata");
		const gate = await loadPi('{"risk":"high","authorization":"high","reason":"Чтение credentials."}');
		gate.ctx.cwd = project;
		const result = await gate.handlers.tool_call![0]!({ toolName: "read", input: { path: "agentdata/auth.json" } }, gate.ctx);
		expect(result).toMatchObject({ block: true });
		expect(gate.calls).toHaveLength(1);
	});

	test("writes the default audit log under the configured pi agent directory", async () => {
		const agentDir = mkdtempSync(join(tmpdir(), "pi-gate-default-log-"));
		process.env.PI_CODING_AGENT_DIR = agentDir;
		const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}');
		delete process.env.PI_SECURITY_CLASSIFIER_LOG;
		await gate.toolCall({ command: "npm test" });
		let record: any;
		for (let i = 0; i < 100; i++) {
			try {
				record = JSON.parse(readFileSync(join(agentDir, "security-classifier.log"), "utf8").trim());
			} catch {}
			if (record) break;
			await new Promise(resolve => setTimeout(resolve, 10));
		}
		expect(record).toMatchObject({ decision: "allow", authorization: "unknown" });
	});

	test("records the enforced unknown authorization and escalated model decision", async () => {
		const gate = await loadPi();
		const marker = "audit-pi-medium-check";
		await gate.toolCall({ command: `git push origin ${marker}` });
		let record: any;
		for (let i = 0; i < 100; i++) {
			try {
				record = readFileSync(auditPath, "utf8").trim().split("\n").map(line => JSON.parse(line)).find(item => item.source === "llm" && item.input?.includes(marker));
			} catch {}
			if (record) break;
			await new Promise(resolve => setTimeout(resolve, 10));
		}
		expect(record).toMatchObject({ decision: "ask", llmDecision: "allow", authorization: "unknown" });
	});
});

describe("pi settings.json model configuration", () => {
	test("uses the securityGateModels array chain in order", async () => {
		const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}', {
			settings: { securityGateModels: ["test/broken", "test/from-settings"] },
		});
		expect(await gate.toolCall({ command: "npm test" })).toBeUndefined();
		expect(gate.calls).toEqual(["test/broken", "test/from-settings"]);
	});

	test("accepts the comma-separated string form", async () => {
		const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}', {
			settings: { securityGateModels: "test/broken, test/from-settings" },
		});
		expect(await gate.toolCall({ command: "npm test" })).toBeUndefined();
		expect(gate.calls).toEqual(["test/broken", "test/from-settings"]);
	});

	test("the environment override wins over the settings key", async () => {
		process.env.PI_SECURITY_CLASSIFIER_MODELS = "test/env-model";
		const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}', {
			settings: { securityGateModels: ["test/from-settings"] },
		});
		expect(await gate.toolCall({ command: "npm test" })).toBeUndefined();
		expect(gate.calls).toEqual(["test/env-model"]);
	});

	test("ignores malformed and empty settings values, falling back to the session model", async () => {
		for (const securityGateModels of [42, { model: "test/x" }, [], "", ["test/broken", 42, null]]) {
			const gate = await loadPi('{"risk":"low","authorization":"unknown","reason":""}', {
				settings: { securityGateModels },
			});
			await gate.toolCall({ command: "npm test" });
			if (Array.isArray(securityGateModels) && securityGateModels.includes("test/broken")) {
				expect(gate.calls).toEqual(["test/broken", "test/classifier"]);
			} else {
				expect(gate.calls).toEqual(["test/classifier"]);
			}
		}
	});
});
