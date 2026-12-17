import { App } from "obsidian";
import { importDraft, importSelection } from "./media";
import { TwitterClient, xClient } from "./twitter";
import type { HttpRequest } from "./xApi";

const credentials = { apiKey: "ak", apiSecret: "as", accessToken: "at", accessTokenSecret: "ats" };
const draft = (text: string) => ({ text, attachments: [] });
function setup() {
	const app = new App();

	const calls: string[] = [];
	const tweets: unknown[] = [];
	const request: HttpRequest = async ({ url, method, body }) => {
		calls.push(method + " " + new URL(url).pathname);
		const payload = JSON.parse(body ?? "{}");
		if (url.endsWith("/tweets")) tweets.push(payload);
		if ((payload.text === "second" && tweets.length === 2) || payload.media_type === "image/jpeg")
			return { status: 429, text: "", json: { title: "Rate limited" } };
		return {
			status: 200,
			text: "",
			json: {
				data: { id: String(tweets.length), name: "Test", username: "test", text: payload.text },
			},
		};
	};
	const client = new TwitterClient(app, xClient(credentials, request));
	return { client, app, calls, tweets };
}

it("resolves Unicode and parenthesized note images without leaking paths", async () => {
	const { app, client, tweets } = setup();
	const path = "東京 (1).png";
	await app.vault.createBinary(path, new Uint8Array([1]).buffer);
	const resolve = vi.fn((name: string) => app.vault.getFileByPath(name));
	const imported = importDraft(`hello ![[${path}]]`, resolve);
	expect(resolve).toHaveBeenCalledWith(path);
	expect(imported.attachments[0]).toBe(app.vault.getFileByPath(path));
	await client.postTweet(imported);
	await client.postTweet({ text: "literal [[demo.png]]", attachments: imported.attachments });
	expect(resolve).toHaveBeenCalledOnce();
	expect(tweets).toEqual([
		{ text: "hello", media: { media_ids: ["0"] } },
		{ text: "literal [[demo.png]]", media: { media_ids: ["1"] } },
	]);
});

it("aborts the entire thread when a later upload fails", async () => {
	const { app, client, tweets } = setup();
	const image = await app.vault.createBinary("bad.jpg", new Uint8Array([1]).buffer);
	const result = await client.postThread([draft("first"), { text: "last", attachments: [image] }]);
	expect(result.error).toContain("Rate limited");
	expect(tweets).toEqual([]);
});

it("rejects missing attachments before posting", async () => {
	const { client, tweets, app, calls } = setup();
	const image = await new App().vault.createBinary("missing.png", new Uint8Array([1]).buffer);
	const first = await app.vault.createBinary("first.png", new Uint8Array([1]).buffer);
	const result = await client.postThread([
		{ text: "first", attachments: [first] },
		{ text: "last", attachments: [image] },
	]);
	expect(result.error).toContain("missing.png");
	expect(calls).toEqual([]);
	expect(tweets).toEqual([]);
});

it("preflights the weighted length of later rows", async () => {
	const { client, tweets } = setup();
	await client.postThread(["first", "界".repeat(141)].map(draft));
	expect(tweets).toEqual([]);
});

it("retries only remaining rows chained to the last live id", async () => {
	const { client, tweets } = setup();
	const content = ["first", "second", "third"].map(draft);
	const result = await client.postThread(content);
	expect(result).toMatchObject({
		status: "partial",
		posted: [{ data: { id: "1" } }],
		remaining: content.slice(1),
		lastPostedId: "1",
	});
	const retry = await client.postThread(result.remaining, result.lastPostedId);
	expect(retry.status).toBe("complete");
	expect(tweets).toEqual([
		{ text: "first" },
		...["second", "second"].map((text) => ({ text, reply: { in_reply_to_tweet_id: "1" } })),
		{ text: "third", reply: { in_reply_to_tweet_id: "3" } },
	]);
});

it("posts a single tweet and a thread without looking up the user", async () => {
	const { client, calls } = setup();
	await client.postTweet(draft("hello"));
	await client.postThread(["one", "two"].map(draft));
	expect(calls).toEqual(Array(3).fill("POST /2/tweets"));
});

it("checks credentials only on explicit verification", async () => {
	const { client, calls } = setup();
	await client.verifyCredentials();
	expect(calls).toEqual(["GET /2/users/me"]);
});

it("imports image-only rows before splitting without counting the link as text", async () => {
	const { app } = setup();
	const path = "素材/図 (1).PNG";
	const file = await app.vault.createBinary(path, new Uint8Array([1]).buffer);
	const resolve = (name: string) => app.vault.getFileByPath(name);
	const source = "a".repeat(280) + ` [[${path}]]`;
	expect(importSelection(source, resolve, true)).toEqual([
		{ text: "a".repeat(280), attachments: [file] },
	]);
	expect(
		importSelection(`THREAD START\n[[${path}]]\n---\n[[note]]\nTHREAD END`, resolve, true),
	).toEqual([{ text: "", attachments: [file] }, draft("[[note]]")]);
	expect(() => importSelection("![[missing.png]]", resolve, true)).toThrow("missing.png");
});
