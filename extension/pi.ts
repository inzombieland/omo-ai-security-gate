import { getAgentDir, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { registerGate } from "./gate.ts";

export default function (pi: ExtensionAPI): void {
	registerGate(pi, {
		envPrefix: "PI",
		agentDir: getAgentDir(),
		// shortcut: pi has no input attribution/correlation; revisit when the host exposes it.
		matcherFor: () => () => false,
		authorizationUnavailable: true,
	});
}
