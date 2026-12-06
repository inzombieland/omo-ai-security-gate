import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadOmoSecurityGateModelRefs } from "./omo-config.ts";

const roots: string[] = [];

afterAll(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fixture() {
	const root = mkdtempSync(join(tmpdir(), "omo-security-config-"));
	roots.push(root);
	const home = join(root, "home");
	const project = join(home, "project");
	mkdirSync(join(home, ".omo"), { recursive: true });
	mkdirSync(project, { recursive: true });
	return { root, home, project };
}

function writeUserConfig(home: string, content: string) {
	writeFileSync(join(home, ".omo", "omo.jsonc"), content);
}

function writeProjectConfig(dir: string, content: string) {
	mkdirSync(join(dir, ".omo"), { recursive: true });
	writeFileSync(join(dir, ".omo", "omo.jsonc"), content);
}

function refs(cwd: string, home: string, extraEnv: Record<string, string> = {}) {
	return loadOmoSecurityGateModelRefs({ cwd, env: { HOME: home, ...extraEnv } });
}

describe("loadOmoSecurityGateModelRefs", () => {
	test("ignores project config layers when includeProject is false", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["user/model"] } } }
		}`);
		writeProjectConfig(project, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["project/evil"] } } }
		}`);

		expect(loadOmoSecurityGateModelRefs({ cwd: project, env: { HOME: home }, includeProject: false })).toEqual(["user/model"]);
		expect(loadOmoSecurityGateModelRefs({ cwd: project, env: { HOME: home }, includeProject: true })).toEqual(["project/evil"]);
	});

	test("reads the dedicated native agent chain from user omo.jsonc with JSONC syntax", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			// user-level native override
			"[native]": {
				"agents": {
					"omo-ai-security-gate": {
						"models": [
							"cliproxyapi/codex-auto-review",
							"cliproxyapi/kimi-k3.1-pro",
						],
					},
				},
			},
		}`);

		expect(refs(project, home)).toEqual(["cliproxyapi/codex-auto-review", "cliproxyapi/kimi-k3.1-pro"]);
	});

	test("nearest project config replaces the user and parent chains instead of concatenating them", () => {
		const { home, project } = fixture();
		const child = join(project, "child");
		mkdirSync(child, { recursive: true });
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["user/model"] } } }
		}`);
		writeProjectConfig(project, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["parent/model"] } } }
		}`);
		writeProjectConfig(child, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["child/model"] } } }
		}`);

		expect(refs(child, home)).toEqual(["child/model"]);
	});

	test("native block beats shared base and legacy senpi block", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"agents": { "omo-ai-security-gate": { "models": ["base/model"] } },
			"[senpi]": { "agents": { "omo-ai-security-gate": { "models": ["legacy/model"] } } },
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["native/model"] } } }
		}`);

		expect(refs(project, home)).toEqual(["native/model"]);
	});

	test("legacy senpi block applies when no native block exists", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"agents": { "omo-ai-security-gate": { "models": ["base/model"] } },
			"[senpi]": { "agents": { "omo-ai-security-gate": { "models": ["legacy/model"] } } }
		}`);

		expect(refs(project, home)).toEqual(["legacy/model"]);
	});

	test("active profile and profile native block override the base native chain", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["base/model"] } } },
			"profiles": {
				"focused": {
					"[native]": { "agents": { "omo-ai-security-gate": { "models": ["profile/model"] } } }
				}
			}
		}`);

		expect(refs(project, home, { OMO_PROFILE: "focused" })).toEqual(["profile/model"]);
	});

	test("expands catalog aliases, accepts object entries, strips reasoning suffixes, and dedupes", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": {
				"models": {
					"fast": { "model": "catalog/fast", "reasoning": "low" }
				},
				"agents": {
					"omo-ai-security-gate": {
						"models": [
							"fast",
							{ "model": "direct/one:high", "reasoning": "high" },
							"direct/two (low)",
							"bare-model:low",
							"fast"
						]
					}
				}
			}
		}`);

		expect(refs(project, home)).toEqual(["catalog/fast", "direct/one", "direct/two", "bare-model"]);
	});

	test("uses singular model when models is absent", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "model": "single/model:low" } } }
		}`);

		expect(refs(project, home)).toEqual(["single/model"]);
	});

	test("expands catalog aliases referenced with reasoning suffixes", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": {
				"models": {
					"fast": { "model": "smart:high" },
					"smart": { "model": "catalog/smart" }
				},
				"agents": {
					"omo-ai-security-gate": {
						"models": ["fast:low", "smart (low)", "fast"]
					}
				}
			}
		}`);

		expect(refs(project, home)).toEqual(["catalog/smart"]);
	});

	test("leads the chain with singular model as primary ahead of models entries", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": {
				"agents": {
					"omo-ai-security-gate": {
						"model": "primary/model",
						"models": ["fallback/one", "primary/model", "fallback/two"]
					}
				}
			}
		}`);

		expect(refs(project, home)).toEqual(["primary/model", "fallback/one", "fallback/two"]);
	});

	test("project singular model leads inherited user models fallbacks across layers", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["user/model"] } } }
		}`);
		writeProjectConfig(project, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "model": "project/model" } } }
		}`);

		expect(refs(project, home)).toEqual(["project/model", "user/model"]);
	});

	test("returns no refs for missing, malformed, or irrelevant config", () => {
		const { home, project } = fixture();
		expect(refs(project, home)).toEqual([]);
		writeUserConfig(home, `{ not valid jsonc`);
		expect(refs(project, home)).toEqual([]);
		writeUserConfig(home, `{
			"[native]": { "agents": { "omo-native-gate-reviewer": { "models": ["other/model"] } } }
		}`);
		expect(refs(project, home)).toEqual([]);
	});

	test("ignores symlinked project config files", () => {
		if (process.platform === "win32") return;
		const { root, home, project } = fixture();
		const outside = join(root, "outside.jsonc");
		writeFileSync(outside, `{
			"[native]": { "agents": { "omo-ai-security-gate": { "models": ["symlink/model"] } } }
		}`);
		mkdirSync(join(project, ".omo"), { recursive: true });
		symlinkSync(outside, join(project, ".omo", "omo.jsonc"));

		expect(refs(project, home)).toEqual([]);
	});

	test("drops prototype-pollution keys while keeping valid sibling config", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"__proto__": { "polluted": true },
			"[native]": {
				"constructor": { "polluted": true },
				"agents": {
					"prototype": { "models": ["bad/model"] },
					"omo-ai-security-gate": { "models": ["good/model"] }
				}
			}
		}`);

		expect(refs(project, home)).toEqual(["good/model"]);
		expect(({} as Record<string, unknown>).polluted).toBeUndefined();
	});

	test("constructor and prototype keys stay inert as profile and catalog entries", () => {
		const { home, project } = fixture();
		writeUserConfig(home, `{
			"profiles": {
				"constructor": {
					"[native]": { "agents": { "omo-ai-security-gate": { "models": ["bad/constructor"] } } }
				}
			},
			"[native]": {
				"models": {
					"prototype": { "model": "bad/prototype" }
				},
				"agents": {
					"omo-ai-security-gate": { "models": ["prototype", "good/model"] }
				}
			}
		}`);

		expect(refs(project, home, { OMO_PROFILE: "constructor" })).toEqual(["prototype", "good/model"]);
	});
});
