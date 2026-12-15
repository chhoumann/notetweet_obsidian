import { expect, test } from "vitest";
import { createNoteTweetE2EHarness, PLUGIN_ID } from "./harness";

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
