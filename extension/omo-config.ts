import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseTree, type Node, type ParseError } from "jsonc-parser";

const CONFIG_BASENAMES = ["omo.jsonc", "omo.json"] as const;
const HARNESS_KEYS = new Set(["[senpi]", "[native]", "[opencode]", "[codex]", "[omo]"]);
const CONTROL_KEYS = new Set(["profiles", ...HARNESS_KEYS]);
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const REASONING_LEVELS = new Set(["off", "minimal", "low", "medium", "high", "xhigh", "max", "auto", "none"]);

type JsonObject = Record<string, unknown>;

type LoaderOptions = {
	cwd?: string;
	env?: Record<string, string | undefined>;
	// Project-layer config can redirect the security classifier, so the caller passes
	// includeProject=false when the host has not trusted the session project. Only the
	// user-level chain applies then, mirroring pi's settings trust semantics.
	includeProject?: boolean;
};

function isPlainObject(value: unknown): value is JsonObject {
	if (!value || typeof value !== "object" || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

function copyConfigValue(value: unknown): unknown {
	if (Array.isArray(value)) return value.map(copyConfigValue);
	if (!isPlainObject(value)) return value;
	const copy: JsonObject = {};
	for (const [key, child] of Object.entries(value)) {
		if (!FORBIDDEN_KEYS.has(key)) copy[key] = copyConfigValue(child);
	}
	return copy;
}

function mergeConfig(base: JsonObject, override: JsonObject): JsonObject {
	const merged: JsonObject = {};
	for (const [key, value] of Object.entries(base)) {
		if (!FORBIDDEN_KEYS.has(key)) merged[key] = copyConfigValue(value);
	}
	for (const [key, value] of Object.entries(override)) {
		if (FORBIDDEN_KEYS.has(key)) continue;
		if (isPlainObject(merged[key]) && isPlainObject(value)) {
			merged[key] = mergeConfig(merged[key] as JsonObject, value);
		} else {
			merged[key] = copyConfigValue(value);
		}
	}
	return merged;
}

function withoutControlKeys(config: JsonObject): JsonObject {
	const result: JsonObject = {};
	for (const [key, value] of Object.entries(config)) {
		if (!CONTROL_KEYS.has(key) && !FORBIDDEN_KEYS.has(key)) result[key] = copyConfigValue(value);
	}
	return result;
}

function astValue(node: Node): unknown {
	if (node.type === "object") {
		const value: JsonObject = {};
		for (const property of node.children ?? []) {
			const [keyNode, childNode] = property.children ?? [];
			if (keyNode?.type !== "string" || typeof keyNode.value !== "string" || !childNode) continue;
			if (!FORBIDDEN_KEYS.has(keyNode.value)) value[keyNode.value] = astValue(childNode);
		}
		return value;
	}
	if (node.type === "array") return (node.children ?? []).map(astValue);
	return node.value;
}

function parseConfigFile(path: string): JsonObject | undefined {
	try {
		if (lstatSync(path).isSymbolicLink()) return undefined;
		const errors: ParseError[] = [];
		const tree = parseTree(readFileSync(path, "utf8"), errors, { allowTrailingComma: true });
		if (errors.length > 0 || !tree || tree.type !== "object") return undefined;
		const parsed = astValue(tree);
		return isPlainObject(parsed) ? parsed : undefined;
	} catch {
		return undefined;
	}
}

function existingConfigPath(directory: string): string | undefined {
	const configDir = join(directory, ".omo");
	try {
		if (lstatSync(configDir).isSymbolicLink()) return undefined;
	} catch {
		return undefined;
	}
	for (const basename of CONFIG_BASENAMES) {
		const candidate = join(configDir, basename);
		try {
			if (existsSync(candidate) && !lstatSync(candidate).isSymbolicLink()) return candidate;
		} catch {
			// Ignore unreadable candidate.
		}
	}
	return undefined;
}

function userConfigPath(home: string): string | undefined {
	for (const basename of CONFIG_BASENAMES) {
		const candidate = join(home, ".omo", basename);
		try {
			if (existsSync(candidate) && !lstatSync(candidate).isSymbolicLink()) return candidate;
		} catch {
			// Ignore unreadable candidate.
		}
	}
	return undefined;
}

function realpathOrResolved(path: string): string {
	try {
		return realpathSync(path);
	} catch {
		return resolve(path);
	}
}

function projectConfigPaths(cwd: string, home: string): string[] {
	const paths: string[] = [];
	const homeResolved = resolve(home);
	const homeReal = realpathOrResolved(home);
	let current = resolve(cwd);
	for (let depth = 0; depth < 256; depth += 1) {
		if (current === homeResolved || realpathOrResolved(current) === homeReal) break;
		const candidate = existingConfigPath(current);
		if (candidate) paths.push(candidate);
		const parent = dirname(current);
		if (parent === current) break;
		current = parent;
	}
	return paths.reverse();
}

function selectedProfile(config: JsonObject, env: Record<string, string | undefined>): JsonObject | undefined {
	let name = env.OMO_PROFILE || env.OCX_PROFILE || "";
	if (!name) {
		const match = /(?:^|[\\/])profiles[\\/]([^\\/]+)[\\/]*$/.exec(env.OPENCODE_CONFIG_DIR || "");
		name = match?.[1] || "";
	}
	if (!name) return undefined;
	const profiles = config.profiles;
	if (!isPlainObject(profiles)) return undefined;
	const profile = profiles[name];
	return isPlainObject(profile) ? profile : undefined;
}

function harnessView(config: JsonObject): JsonObject {
	let view = withoutControlKeys(config);
	const legacy = config["[senpi]"];
	if (isPlainObject(legacy)) view = mergeConfig(view, legacy);
	const native = config["[native]"];
	if (isPlainObject(native)) view = mergeConfig(view, native);
	return view;
}

function configView(config: JsonObject, env: Record<string, string | undefined>): JsonObject {
	let view = harnessView(config);
	const profile = selectedProfile(config, env);
	if (!profile) return view;
	view = mergeConfig(view, withoutControlKeys(profile));
	const legacy = profile["[senpi]"];
	if (isPlainObject(legacy)) view = mergeConfig(view, legacy);
	const native = profile["[native]"];
	if (isPlainObject(native)) view = mergeConfig(view, native);
	return view;
}

function stripReasoningSuffix(reference: string): string {
	let result = reference.trim();
	const parenthesized = /\s*\(([^()]+)\)\s*$/.exec(result);
	if (parenthesized && REASONING_LEVELS.has(parenthesized[1].trim().toLowerCase())) {
		result = result.slice(0, parenthesized.index).trim();
	} else {
		const spaced = /\s+([^\s]+)\s*$/.exec(result);
		if (spaced && REASONING_LEVELS.has(spaced[1].trim().toLowerCase())) {
			result = result.slice(0, spaced.index).trim();
		}
	}
	const colon = result.lastIndexOf(":");
	if (colon > 0) {
		const suffix = result.slice(colon + 1).trim().toLowerCase();
		const base = result.slice(0, colon).trim();
		if (REASONING_LEVELS.has(suffix) && (suffix !== "max" || base.includes("/"))) result = base;
	}
	return result;
}

function expandCatalogAlias(reference: string, catalog: JsonObject | undefined, seen = new Set<string>()): string | undefined {
	// Reasoning suffixes are stripped per lookup step: the gate ignores reasoning anyway, and an
	// alias referenced as `fast:low` names the same catalog entry as `fast`.
	const key = stripReasoningSuffix(reference);
	if (seen.has(key)) return undefined;
	if (!catalog) return key;
	const entry = catalog[key];
	if (!isPlainObject(entry) || typeof entry.model !== "string") return key;
	seen.add(key);
	return expandCatalogAlias(entry.model, catalog, seen);
}

function normalizeEntry(entry: unknown, catalog: JsonObject | undefined): string | undefined {
	let reference: unknown;
	if (typeof entry === "string") {
		reference = entry;
	} else if (isPlainObject(entry) && typeof entry.model === "string") {
		reference = entry.model;
	}
	if (typeof reference !== "string") return undefined;
	const expanded = expandCatalogAlias(reference.trim(), catalog);
	if (!expanded) return undefined;
	const normalized = stripReasoningSuffix(expanded);
	return normalized || undefined;
}

export function loadOmoSecurityGateModelRefs(options: LoaderOptions = {}): string[] {
	const env = options.env ?? process.env;
	const home = env.HOME || env.USERPROFILE || homedir();
	const cwd = options.cwd ?? process.cwd();
	const paths: string[] = [];
	const userPath = userConfigPath(home);
	if (userPath) paths.push(userPath);
	if (options.includeProject !== false) paths.push(...projectConfigPaths(cwd, home));
	if (paths.length === 0) return [];

	let merged: JsonObject = {};
	for (const path of paths) {
		const parsed = parseConfigFile(path);
		if (parsed) merged = mergeConfig(merged, parsed);
	}
	const view = configView(merged, env);
	const agents = view.agents;
	if (!isPlainObject(agents)) return [];
	const agent = agents["omo-ai-security-gate"];
	if (!isPlainObject(agent)) return [];

	// Upstream composition (senpi-task agentModelCandidates): singular `model` is the primary and
	// leads the chain, `models` entries follow as fallbacks; both fields may coexist after layering.
	const entries: unknown[] = agent.model === undefined ? [] : [agent.model];
	if (Array.isArray(agent.models)) entries.push(...agent.models);
	const catalog = isPlainObject(view.models) ? view.models : undefined;
	const refs: string[] = [];
	const seen = new Set<string>();
	for (const entry of entries) {
		const normalized = normalizeEntry(entry, catalog);
		if (normalized && !seen.has(normalized)) {
			seen.add(normalized);
			refs.push(normalized);
		}
	}
	return refs;
}
