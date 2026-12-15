// Diagnostic rules adapted from obsidianmd/eslint-plugin 0.6.0 (see LICENSE).
import { commandName } from "./commands.mjs";
import { preferActiveDoc } from "./document.mjs";
import { noGlobalThis, preferWindowTimers } from "./globals.mjs";
import { detachLeaves, noManualHeadings } from "./lifecycle.mjs";
import { noStaticStyles } from "./styles.mjs";

export default {
	meta: { name: "obsidianmd" },
	rules: {
		"commands/no-plugin-name-in-command-name": commandName,
		"detach-leaves": { createOnce: detachLeaves },
		"no-global-this": { createOnce: noGlobalThis },
		"no-static-styles-assignment": { createOnce: noStaticStyles },
		"prefer-active-doc": { createOnce: preferActiveDoc },
		"prefer-window-timers": { createOnce: preferWindowTimers },
		"settings-tab/no-manual-html-headings": { createOnce: noManualHeadings },
	},
};
