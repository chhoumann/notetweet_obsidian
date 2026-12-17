import { expect, test } from "vitest";
import { createNoteTweetE2EHarness, PLUGIN_ID, WAIT_OPTS } from "./harness";

const getContext = createNoteTweetE2EHarness("notetweet-compose");

test("keeps the compose toolbar clear of a long first line at default and narrow widths", async () => {
	const { obsidian } = getContext();
	await obsidian.command(`${PLUGIN_ID}:post-tweet`).run();
	const layouts = await obsidian.dev.evalJson<
		{ area: DOMRectReadOnly; controls: DOMRectReadOnly[] }[]
	>(
		`(() => {
			const modal = document.querySelector(".nt-compose-modal");
			try {
				const area = modal.querySelector("textarea.tweetArea");
				area.focus();
				area.value = "Keep the whole first line readable as this post wraps. ".repeat(4);
				area.dispatchEvent(new Event("input", { bubbles: true }));
				const toolbar = modal.querySelector(".nt-controls");
				const controls = [toolbar, ...toolbar.querySelectorAll("button")];
				return ["", modal.offsetWidth / 2 + "px"].map(width => {
					modal.style.width = width;
					return {
						area: area.getBoundingClientRect().toJSON(),
						controls: controls.map(el => el.getBoundingClientRect().toJSON()),
					};
				});
			} finally {
				modal.dispatchEvent(new KeyboardEvent("keydown", {
					key: "Escape", code: "Escape", keyCode: 27, which: 27, bubbles: true,
				}));
			}
		})()`,
	);

	expect(layouts[1].area.width).toBeLessThan(layouts[0].area.width);
	for (const { area, controls } of layouts) {
		expect(area.width * area.height).toBeGreaterThan(0);
		expect(controls.length).toBeGreaterThan(1);
		for (const rect of controls) {
			expect(rect.width * rect.height).toBeGreaterThan(0);
			const width = Math.min(area.right, rect.right) - Math.max(area.left, rect.left);
			const height = Math.min(area.bottom, rect.bottom) - Math.max(area.top, rect.top);
			expect
				.soft(
					Math.max(0, width) * Math.max(0, height),
					`Compose toolbar overlaps the ${area.width}px textarea`,
				)
				.toBe(0);
		}
	}
	expect(await obsidian.dev.runtimeErrors()).toEqual([]);
});

test.each(["post-tweet", "post-file-as-thread"])(
	"%s retries only the unsent rows as replies",
	async (command) => {
		const { obsidian, sandbox } = getContext();
		const path = sandbox.path(command + ".md");
		await sandbox.writeNote({
			path: command + ".md",
			body: ["THREAD START", "First", "---", "Second", "THREAD END"].join("\n"),
		});
		await obsidian.open({ path });
		await obsidian.waitForActiveFile(path);

		const dismiss = `[...document.querySelectorAll("button")].find(b => b.textContent === "Great!")?.click()`;
		try {
			await obsidian.dev.evalJson<boolean>(`(() => {
			const p = app.plugins.plugins.notetweet;
			p.settings.accounts = [{id:"fixture",name:"Fixture"}];
			p.settings.defaultAccountId = "fixture";
			p.settings.postTweetTag = "";
			p.settings.scheduling.enabled = true;
			const calls = window.__ntRetry = [];
			p.accountClient = () => ({
				async postThread(drafts, replyTo) {
					const texts = drafts.map(d => d.text);
					calls.push({texts, replyTo});
					const first = calls.length === 1;
					return {
						status: first ? "partial" : "complete",
						posted: [{data: {text:texts[0],id:String(calls.length)}}],
						remaining: drafts.slice(1),
						lastPostedId: String(calls.length),
						error: first ? "Rate limited" : undefined
					};
				}
			});
			if (${command === "post-tweet"}) {
				const editor = app.workspace.activeLeaf.view.editor;
				editor.setSelection({line:0,ch:0}, editor.offsetToPos(editor.getValue().length));
			}
			app.commands.executeCommandById("notetweet:${command}");
			document.querySelector(".nt-btn-cta")?.click();
			return true;
		})()`);
			const waitForPosted = () =>
				obsidian.waitFor(
					() =>
						obsidian.dev.evalJson<boolean>('Boolean(document.querySelector(".nt-posted-list"))'),
					WAIT_OPTS,
				);
			await waitForPosted();
			await obsidian.dev.evalJson<boolean>(`(() => { ${dismiss}; return true; })()`);
			await obsidian.waitFor(
				() =>
					obsidian.dev.evalJson<boolean>(
						'Boolean(document.querySelector(".postTweetModal:not([inert]) .nt-btn-cta"))',
					),
				WAIT_OPTS,
			);
			const state = await obsidian.dev.evalJson(`({
			rows:[...document.querySelectorAll(".tweetArea")].map(a=>a.value),
			accountLocked:document.querySelector(".nt-account-select").disabled,
			canSchedule:Boolean(document.querySelector(".nt-btn-ghost"))
		})`);
			expect(state).toEqual({ rows: ["Second"], accountLocked: true, canSchedule: false });
			await obsidian.dev.evalJson<boolean>(
				'(() => {document.querySelector(".nt-btn-cta").click(); return true;})()',
			);
			await waitForPosted();
			expect(await obsidian.dev.evalJson("window.__ntRetry")).toEqual([
				{ texts: ["First", "Second"] },
				{ texts: ["Second"], replyTo: "1" },
			]);
			expect(await obsidian.dev.runtimeErrors()).toEqual([]);
		} finally {
			await obsidian.dev.evalJson<boolean>(`(() => {
			${dismiss};
			delete window.__ntRetry;
			return true;
		})()`);
		}
	},
);
