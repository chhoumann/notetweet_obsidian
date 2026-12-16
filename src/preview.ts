import type { App, CliData } from "obsidian";
import { analyzeTweetText } from "./textAnalysis";
import { parseThread, splitIntoTweets } from "./tweet";
import { isVaultFile } from "./vaultFiles";

export async function previewNote(app: App, { path, thread }: CliData): Promise<string> {
	const file = path === undefined ? app.workspace.getActiveFile() : app.vault.getFileByPath(path);
	if (!isVaultFile(file) || file.extension !== "md") {
		return JSON.stringify({ error: "Choose a Markdown note in this vault." });
	}
	try {
		const source = await app.vault.read(file);
		const parts = thread === "true" ? parseThread(source) : splitIntoTweets(source);
		const posts = parts.map((text) => {
			const { weightedLength, valid } = analyzeTweetText(text);
			return { text, weightedLength, valid };
		});
		return JSON.stringify({ posts, valid: posts.length > 0 && posts.every((post) => post.valid) });
	} catch (error) {
		return JSON.stringify({ error: error instanceof Error ? error.message : String(error) });
	}
}
