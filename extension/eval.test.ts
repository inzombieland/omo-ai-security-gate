import { expect, test } from "bun:test";

import { classifierCompletionContent } from "./eval.ts";

test("rejects length-stopped eval completions before parsing JSON", () => {
	expect(() => classifierCompletionContent({
		choices: [{ finish_reason: "length", message: { content: '{"risk":"low","authorization":"high","reason":""}' } }],
	})).toThrow(/length/);
});
