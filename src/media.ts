import type { TFile } from "obsidian";
import { parseThread, splitIntoTweets, type TweetDraft } from "./tweet";
import { isVaultFile } from "./vaultFiles";

/** X accepts at most four images per post. */
export const MAX_MEDIA = 4;
const imageTypes = new Map([
	["gif", "image/gif"],
	["jpg", "image/jpeg"],
	["jpeg", "image/jpeg"],
	["tiff", "image/tiff"],
	["tif", "image/tiff"],
	["png", "image/png"],
	["webp", "image/webp"],
	["bmp", "image/bmp"],
]);

export function imageMime(extension: string): string | undefined {
	return imageTypes.get(extension.toLowerCase());
}

export function imageExtension(mime: string): string | undefined {
	for (const [extension, type] of imageTypes) if (type === mime) return extension;
}

/** Resolve wiki links once, relative to the Markdown note they came from. */
export function importDraft(source: string, resolve: (path: string) => TFile | null): TweetDraft {
	const attachments: TFile[] = [];
	const text = source.replace(
		/!?\[\[([^\[\]\r\n|]+)(?:\|[^\]\r\n]*)?\]\]/g,
		(link, path: string) => {
			const extension = path.split(".").at(-1);
			if (!path.includes(".") || !imageMime(extension)) return link;
			const file = resolve(path);
			if (!isVaultFile(file)) throw new Error(`Could not find image '${path}' in the vault.`);
			attachments.push(file);
			return "";
		},
	);
	return { text: attachments.length ? text.trim() : text, attachments };
}

export function importSelection(
	source: string,
	resolve: (path: string) => TFile | null,
	autoSplit: boolean,
): TweetDraft[] {
	let thread: string[];
	try {
		thread = parseThread(source);
	} catch {
		const draft = importDraft(source, resolve);
		if (!autoSplit || !draft.text.trim()) return [draft];
		return splitIntoTweets(draft.text).map((text, index) => ({
			text,
			attachments: index === 0 ? draft.attachments : [],
		}));
	}
	return thread.map((text) => importDraft(text, resolve));
}
