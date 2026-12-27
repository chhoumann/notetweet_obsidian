import { resolve, sep } from "node:path";
import type { RolldownOutput } from "rolldown";
import { build, rolldownVersion } from "vite";
import { expect, it } from "vitest";
import { devDependencies } from "../package.json";

it("ships only plugin code and uses only Obsidian at runtime", async () => {
	const [{ output }] = (await build({
		logLevel: "silent",
		build: { write: false },
	})) as RolldownOutput[];

	expect(output.map(({ fileName }) => fileName)).toEqual(["main.js"]);
	const [bundle] = output;
	const source = resolve("src") + sep;
	expect(bundle.moduleIds.filter((id) => !id.startsWith(source))).toEqual([]);
	expect(bundle.imports).toEqual(["obsidian"]);
});

// Vite accepts a range of Rolldown versions, and they minify to different bytes.
// The exact pin keeps main.js reproducible for installers that ignore pnpm-lock.yaml.
it("builds with the pinned Rolldown", () => {
	expect(rolldownVersion).toBe(devDependencies.rolldown);
});
