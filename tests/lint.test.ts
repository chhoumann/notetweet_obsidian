import { spawnSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, mkdtempDisposableSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { expect, it } from "vitest";

function lint(files: Record<string, string>, pluginName = "NoteTweet") {
	using fixture = mkdtempDisposableSync(".lint-");
	copyFileSync(".oxlintrc.json", join(fixture.path, ".oxlintrc.json"));
	cpSync("tools/oxlint-obsidian-plugin", join(fixture.path, "tools/oxlint-obsidian-plugin"), {
		recursive: true,
	});
	writeFileSync(join(fixture.path, "manifest.json"), JSON.stringify({ name: pluginName }));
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

// One independent source file per example. A bad example must report exactly
// once, so duplicate reports cannot mask missed violations in another example.
const rules = {
	"no-static-styles-assignment": {
		valid: [
			"el.style.color = color;",
			"el.style.width = `\${width}px`;",
			'el.style.display = " "; el.style.height = null;',
			'el.style.setProperty("--color", "blue");',
			'el.setAttribute("style", "");',
			'el.setCssStyles({ [key]: "red", top: y, ...styles });',
			'el.setCssProps({ "--color": "blue" });',
		],
		invalid: [
			'el.style.cssText = "color:red";',
			'el.style["--color"] = `red`;',
			"el.style[key] = 0;",
			'el.style.setProperty("color", "red");',
			'el.setAttribute(`style`, "color:red");',
			'el.setCssProps({ "--color": "red", color: "red", width: "2px" });',
			'el.setCssStyles({ [`width`]: "2px" });',
		],
	},
	"prefer-window-timers": {
		valid: [
			"window.setTimeout(run, 0); window.clearInterval(id);",
			"activeWindow.requestAnimationFrame(run); activeWindow.cancelAnimationFrame(id);",
			"export function local(setTimeout) { setTimeout(run); }",
			'import { clearTimeout } from "node:timers"; clearTimeout(id);',
			"timers.setInterval(run);",
		],
		invalid: [
			"setTimeout(run);",
			"setInterval(run);",
			"clearTimeout(id);",
			"clearInterval(id);",
			"requestAnimationFrame(run);",
			"cancelAnimationFrame(id);",
			"activeWindow.setTimeout(run);",
			"activeWindow.clearTimeout(id);",
			"activeWindow.setInterval(run);",
			"activeWindow.clearInterval(id);",
		],
	},
	"no-global-this": {
		valid: [
			"export type Global = typeof globalThis;",
			'export const present = typeof global !== "undefined";',
			"export function local(globalThis) { return globalThis.alert(); }",
			"export const obj = { global: window, globalThis: activeWindow }; obj.global.alert();",
			"export class State { global = true; globalThis() {} }",
		],
		invalid: [
			"globalThis.alert();",
			"global.crypto.randomUUID();",
			"export const obj = { globalThis };",
			"read(obj[global]);",
			"export const present = typeof globalThis.crypto;",
		],
	},
	"prefer-active-doc": {
		valid: [
			"export function local(document) { return document.body; }",
			"export type Doc = typeof document;",
			'export const present = typeof document !== "undefined";',
			"export const doc = activeDocument ?? document;",
			"export const doc = focused ? window.activeDocument : document;",
			"visit([document, el.ownerDocument]); visit([document, ...others]);",
			'window.addEventListener("load", () => render(document));',
			'const listen = () => render(document); registerDomEvent(window, "load", listen);',
			'document.querySelector(".status-bar-item, .workspace-ribbon");',
			'document.body.getElementsByClassName("mod-left-split");',
		],
		invalid: [
			'document.createElement("p");',
			"render(document.body);",
			"document.head.appendChild(style);",
			'document.body.classList.add("test");',
			"const el = createDiv(); document.body.append(el); el.remove();",
			'document.addEventListener("load", () => render(document));',
			'el.addEventListener("load", () => render(document));',
			'document.querySelector(".status-bar, .workspace");',
			'document.find(":not(.status-bar)");',
			"export function local(activeDocument) { return activeDocument || document; }",
		],
	},
	"detach-leaves": {
		valid: [
			'export class View extends Component { onunload(){ ws.detachLeavesOfType("view"); } }',
			'import { Plugin } from "other"; export class A extends Plugin { onunload(){ ws.detachLeavesOfType("view"); } }',
			'import { Plugin } from "obsidian"; export class A extends Plugin { close(){ ws.detachLeavesOfType("view"); } }',
			'import { Plugin } from "obsidian"; export class A extends Plugin { onunload(){ if(ok) ws.detachLeavesOfType("view"); } }',
		],
		invalid: [
			'import { Plugin as Base } from "obsidian"; export class A extends Base { onunload(){ ws.detachLeavesOfType("view"); } }',
			'import * as O from "obsidian"; export class A extends O.Plugin { ["onunload"](){ ws.detachLeavesOfType("view"); } }',
			'import { Plugin } from "obsidian"; class Base extends Plugin {} export class A extends Base { onunload(){ ws.detachLeavesOfType("view"); } }',
			'import { Plugin } from "obsidian"; const Base = class extends Plugin {}; export class A extends Base { onunload(){ ws.detachLeavesOfType("view"); } }',
		],
	},
	"settings-tab/no-manual-html-headings": {
		valid: [
			'export class Tab extends Other { display(){ this.containerEl.createEl("h2"); } }',
			'export class Tab extends PluginSettingTab { display(){ this.containerEl.createEl("div"); other.createEl("h1"); } }',
			'export class Tab extends PluginSettingTab { display(){ let el = this.containerEl; el = other; el.createEl("h3"); } }',
			'export class Tab extends PluginSettingTab { display(){ return class Inner { draw(){ this.containerEl.createEl("h1"); } }; } }',
			"export class Tab extends PluginSettingTab { display(){ new Setting(this.containerEl).setHeading(); } }",
		],
		invalid: [
			'export class Tab extends PluginSettingTab { display(){ this.containerEl.createEl("h1"); } }',
			'export class Tab extends PluginSettingTab { display(){ const { containerEl: el } = this; el.createEl("h6"); } }',
			'export class Tab extends PluginSettingTab { display(){ const el = this.containerEl; run(() => el.createEl("h2")); } }',
			'export class Tab extends PluginSettingTab { draw(containerEl){ containerEl.createEl("h3"); } }',
			'export default class extends PluginSettingTab { draw = () => this.containerEl!.createEl("h4"); }',
		],
	},
	"commands/no-plugin-name-in-command-name": {
		valid: [
			'plugin.addCommand({ name: "NoteTweet helper" });',
			'plugin.addCommand({ name: "NoteTweetü" });',
			"plugin.addCommand({ name: `NoteTweet: Post` });",
			'plugin.addCommand({ [name]: "NoteTweet" });',
			"plugin.addCommand(command);",
		],
		invalid: [
			'plugin.addCommand({ name: "notetweet: Post" });',
			'plugin.addCommand({ "name": "Post (NoteTweet)" });',
			'plugin.addCommand({ ["name"]: "NoteTweet Post" });',
			'plugin.addCommand({ name: "NoteTweet helper (NoteTweet)" });',
		],
	},
};

it("matches the seven Obsidian review rules on allowed and rejected examples", () => {
	const files: Record<string, string> = {};
	const expected: string[] = [];
	for (const [rule, { valid, invalid }] of Object.entries(rules)) {
		for (const [i, source] of [...valid, ...invalid].entries()) {
			const file = `${rule.replace("/", "-")}-${i}.${i % 2 ? "mts" : "cts"}`;
			files[file] = source;
			if (i >= valid.length) expected.push(`${file}: obsidianmd(${rule})`);
		}
	}
	expect(
		lint(files)
			.map(({ filename, code }) => `${basename(filename)}: ${code}`)
			.sort(),
	).toEqual(expected.sort());
});

it("reads the command label from the vault plugin manifest and escapes punctuation", () => {
	const diagnostics = lint(
		{
			"label.ts": 'plugin.addCommand({ name:"My  C++: Post" });',
			"other.ts": 'plugin.addCommand({ name:"NoteTweet: Post" });',
		},
		"My C++",
	);
	expect(diagnostics.map(({ filename, code }) => [basename(filename), code])).toEqual([
		["label.ts", "obsidianmd(commands/no-plugin-name-in-command-name)"],
	]);
});

it("reports a manual heading with an inferred label without crashing the plugin", () => {
	const diagnostics = lint({
		"label.ts": `
  import {PluginSettingTab, Setting} from "obsidian";
  export class Tab extends PluginSettingTab {
    display(){
     const {containerEl} = this;
     const label = "Accounts";
     containerEl.createEl("h2", {text: label});
     new Setting(containerEl);
    }
  }`,
	});
	expect(diagnostics.map(({ code }) => code)).toEqual([
		"obsidianmd(settings-tab/no-manual-html-headings)",
	]);
});
