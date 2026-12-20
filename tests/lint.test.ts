import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempDisposableSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { expect, it } from "vitest";

function lint(files: Record<string, string>) {
	using fixture = mkdtempDisposableSync(".lint-");
	copyFileSync("oxlint.config.mts", join(fixture.path, "oxlint.config.mts"));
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
		import { Plugin, PluginSettingTab, Setting, type TAbstractFile, type TFile } from "obsidian";
		const defaultOptions = {};
		export class Example extends Plugin {
			onload(entry: TAbstractFile) {
				this.addCommand({ id: "post", name: "NoteTweet: Post", hotkeys: [{ modifiers: ["Mod"], key: "p" }], callback() {} });
				document.createElement("p").style.color = "red";
				setTimeout(() => globalThis.alert("message"), 0);
				this.registerInterval(window.setInterval(() => console.log("setInterval"), 1000));
				activeDocument.createElement("style");
				Object.assign(defaultOptions, this.loadData());
				this.app.vault.trash(entry as TFile, true);
				this.app.vault.getFiles().find((file) => file.path === ".obsidian/notes.md");
				return [navigator.platform, localStorage.getItem("language")];
			}
			onunload() { this.app.workspace.detachLeavesOfType("view"); }
		}
		export class SampleModal {}
		export class Settings extends PluginSettingTab {
			display() {
				this.containerEl.createEl("h2", { text: "Accounts" });
				new Setting(this.containerEl).setName("Display options").setHeading();
			}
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
		"plugin.ts: obsidianmd(commands/no-default-hotkeys)",
		"plugin.ts: obsidianmd(commands/no-plugin-name-in-command-name)",
		"plugin.ts: obsidianmd(detach-leaves)",
		"plugin.ts: obsidianmd(hardcoded-config-path)",
		"plugin.ts: obsidianmd(no-forbidden-elements)",
		"plugin.ts: obsidianmd(no-global-this)",
		"plugin.ts: obsidianmd(no-sample-code)",
		"plugin.ts: obsidianmd(no-static-styles-assignment)",
		"plugin.ts: obsidianmd(no-tfile-tfolder-cast)",
		"plugin.ts: obsidianmd(object-assign)",
		"plugin.ts: obsidianmd(platform)",
		"plugin.ts: obsidianmd(prefer-active-doc)",
		"plugin.ts: obsidianmd(prefer-file-manager-trash-file)",
		"plugin.ts: obsidianmd(prefer-get-language)",
		"plugin.ts: obsidianmd(prefer-window-timers)",
		"plugin.ts: obsidianmd(sample-names)",
		"plugin.ts: obsidianmd(settings-tab/no-manual-html-headings)",
		"plugin.ts: obsidianmd(settings-tab/no-problematic-settings-headings)",
		"plugin.ts: obsidianmd(vault/iterate)",
	]);
});
