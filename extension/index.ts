import type { ExtensionAPI as SenpiAPI } from "@code-yeongyu/senpi";
import type { ExtensionAPI as PiAPI } from "@earendil-works/pi-coding-agent";
import { gateDisabled } from "./gate.ts";
import senpiGate from "./senpi.ts";

export default function (pi: SenpiAPI | PiAPI): void | Promise<void> {
	if ("getPermissionPreset" in pi && typeof pi.getPermissionPreset === "function") {
		return senpiGate(pi as SenpiAPI);
	}
	if ("registerToolRenderer" in pi && typeof pi.registerToolRenderer === "function"
		&& "appendUsage" in pi && typeof pi.appendUsage === "function") {
		if (gateDisabled("PI")) return;
		// Only load pi's runtime imports on pi; an OMO install need not contain them.
		return import("./pi.ts").then(({ default: piGate }) => piGate(pi as PiAPI));
	}
	throw new Error("AI security gate: unsupported host API; expected OMO/senpi or pi 1.8.0+. Update the host and gate together.");
}
