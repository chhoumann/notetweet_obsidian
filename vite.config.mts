import { defineConfig } from "vite";

export default defineConfig(({ mode }) => ({
	publicDir: false,
	build: {
		target: "es2020",
		minify: mode === "production",
		sourcemap: mode === "development" ? "inline" : false,
		outDir: ".",
		emptyOutDir: false,
		lib: {
			entry: "src/main.ts",
			formats: ["cjs"],
			fileName: () => "main.js",
		},
		rolldownOptions: { external: ["obsidian"] },
	},
}));
