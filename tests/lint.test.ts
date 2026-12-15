import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempDisposableSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { expect, it } from "vitest";

function lint(files: Record<string, string>) {
	using fixture = mkdtempDisposableSync(".lint-");
	copyFileSync(".oxlintrc.json", join(fixture.path, ".oxlintrc.json"));
	copyFileSync("manifest.json", join(fixture.path, "manifest.json"));
	mkdirSync(join(fixture.path, "src"));
	for (const [file, code] of Object.entries(files))
		writeFileSync(join(fixture.path, "src", file), code);
	const result = spawnSync(
		process.execPath,
		[resolve("node_modules/oxlint/bin/oxlint"), "-f", "json", "src"],
		{
			cwd: fixture.path,
			encoding: "utf8",
		},
	);
	expect(result.status, result.stderr || result.stdout).toBe(1);
	const { diagnostics, number_of_files } = JSON.parse(result.stdout);

	expect(number_of_files).toBe(Object.keys(files).length);
	return diagnostics as { filename: string; code: string }[];
}

it("enforces TypeScript and Obsidian rules and keeps the test exemption local", () => {
	const valid = `
		import { Plugin, type App } from "obsidian";
		export class Example extends Plugin {
			onload() { this.addCommand({ id: "post", name: "Post", callback() {} }); }
		}
		export function render(_app: App, value: any) {
			const _unused = value!;
			const el = activeDocument.createElement("p");
			el.addClass("notice");
			window.setTimeout(() => el.remove(), 0);
		}
	`;
	const violations = `
		import { Plugin, PluginSettingTab } from "obsidian";
		export class Example extends Plugin {
			onload() {
				this.addCommand({ id: "post", name: "NoteTweet: Post", callback() {} });
				document.createElement("p").style.color = "red";
				setTimeout(() => globalThis.alert("message"), 0);
			}
			onunload() { this.app.workspace.detachLeavesOfType("view"); }
		}
		export class Settings extends PluginSettingTab {
			display() { this.containerEl.createEl("h2", { text: "Accounts" }); }
		}
	`;

	const diagnostics = lint({
		"valid.ts": valid,
		"plugin.ts": violations,
		"plugin.test.ts":
			violations +
			`
		import { App } from "obsidian";
		export function run(app: App) { let unused = app; }
	`,
	});
	expect(diagnostics.map(({ filename, code }) => `${basename(filename)}: ${code}`).sort()).toEqual([
		"plugin.test.ts: eslint(no-unused-vars)",
		"plugin.test.ts: eslint(prefer-const)",
		"plugin.test.ts: typescript(consistent-type-imports)",
		"plugin.ts: obsidianmd(commands/no-plugin-name-in-command-name)",
		"plugin.ts: obsidianmd(detach-leaves)",
		"plugin.ts: obsidianmd(no-global-this)",
		"plugin.ts: obsidianmd(no-static-styles-assignment)",
		"plugin.ts: obsidianmd(prefer-active-doc)",
		"plugin.ts: obsidianmd(prefer-window-timers)",
		"plugin.ts: obsidianmd(settings-tab/no-manual-html-headings)",
	]);
});
