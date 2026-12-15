import esbuild from "esbuild";
import { expect, it } from "vitest";
import { createBuildOptions } from "../esbuild.options.mjs";

it("ships only plugin code and uses only Obsidian at runtime", async () => {
	const { metafile } = await esbuild.build({
		...createBuildOptions({ production: true }),
		metafile: true,
		write: false,
		logLevel: "silent",
	});

	const bundle = metafile.outputs["main.js"];
	expect(Object.keys(bundle.inputs).filter((path) => !path.startsWith("src/"))).toEqual([]);
	expect(new Set(bundle.imports.map(({ path }) => path))).toEqual(new Set(["obsidian"]));
});
