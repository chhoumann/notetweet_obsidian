import { App } from "obsidian";
import { Notice, TExternalFile, type App as StubApp } from "../tests/obsidian";
import { ComposeTweetModal, type ComposeOptions } from "./Modals/ComposeTweetModal";
import NoteTweet from "./main";
import type { TwitterClient } from "./twitter";
import type { PostedTweet } from "./xApi";

vi.mock("./Modals/ComposeTweetModal", () => ({
	ComposeTweetModal: { compose: vi.fn() },
}));
const shownPosts = vi.hoisted(() => [] as PostedTweet[][]);
vi.mock("./Modals/TweetsPostedModal", () => ({
	TweetsPostedModal: class {
		constructor(_app: unknown, posts: PostedTweet[]) {
			shownPosts.push(posts);
		}
		open() {}
		waitForClose = Promise.resolve();
	},
}));
vi.mock("./settingsTab", () => ({
	NoteTweetSettingsTab: class {
		update() {}
		hide() {}
	},
}));

const compose = vi.mocked(ComposeTweetModal.compose);
const tweet = (id: string) => ({ data: { id, text: id } }) as PostedTweet;

/** Run the Post tweet command and return the `send` it hands the composer. */
async function composerSend(
	client: Partial<TwitterClient> | null,
	scheduling = false,
): Promise<{ plugin: NoteTweet; send: NonNullable<ComposeOptions["send"]> }> {
	const app = Object.assign(new App(), {
		loadLocalStorage: () => null,
		saveLocalStorage: () => {},
	});
	const plugin = new NoteTweet(app, { id: "notetweet" } as never);
	const commands = new Map<string, () => void>();
	vi.spyOn(plugin, "addCommand").mockImplementation((command) => {
		if (command.callback) commands.set(command.id, command.callback);
		return command;
	});
	await plugin.onload();
	plugin.settings.accounts = [{ id: "acct", name: "Main" }];
	plugin.settings.defaultAccountId = "acct";
	plugin.settings.scheduling.enabled = scheduling;
	vi.spyOn(plugin, "accountClient").mockReturnValue(client as TwitterClient);

	commands.get("post-tweet")?.();
	await vi.waitFor(() => expect(compose).toHaveBeenCalledOnce());
	const send = compose.mock.calls[0][1]?.send;
	if (!send) throw new Error("composer opened without send");
	return { plugin, send };
}

describe("Post tweet command", () => {
	beforeEach(() => {
		compose.mockReset().mockResolvedValue(null);
		Notice.reset();
		shownPosts.length = 0;
	});

	const content = ["a", "b"].map((text) => ({ text, attachments: [] }));
	it("keeps the draft open when the account cannot connect", async () => {
		const { send } = await composerSend(null);
		await expect(send({ content, accountId: "acct" })).resolves.toBeNull();
		expect(Notice.messages.join("\n")).toContain("not connected");
	});

	it.each([0, 1, 2])(
		"reports %i live posts and offers undo only for those posts",
		async (count) => {
			const posted = [tweet("1"), tweet("2")].slice(0, count);
			const result = {
				status: count === 2 ? "complete" : "partial",
				posted,
				remaining: content.slice(count),
				error: count === 2 ? undefined : "429",
			};
			const { send } = await composerSend({ postThread: vi.fn().mockResolvedValue(result) });
			await expect(send({ content, accountId: "acct" })).resolves.toMatchObject({
				status: result.status,
				remaining: result.remaining,
			});
			expect(shownPosts).toEqual(count ? [posted] : []);
			if (count !== 2)
				expect(Notice.messages.join("\n")).toContain(
					count ? "Posted 1 of 2, the rest failed: 429" : "Failed to post tweet: 429",
				);
		},
	);

	it("keeps the draft open when scheduling fails", async () => {
		const { plugin } = await composerSend(null, true);
		plugin.settings.scheduling = {
			...plugin.settings.scheduling,
			enabled: true,
			url: "https://scheduler.invalid",
		};
		const { SelfHostedScheduler } = await import("./scheduler");
		vi.spyOn(SelfHostedScheduler.prototype, "scheduleTweet").mockRejectedValue(
			new Error("offline"),
		);
		const schedule = compose.mock.lastCall[1].schedule;
		await expect(schedule(["later"], 1_800_000_000_000)).resolves.toBe(false);
	});
});

describe("plaintext credential migration on load", () => {
	const credentials = {
		apiKey: " key ",
		apiSecret: "secret",
		accessToken: "token",
		accessTokenSecret: "token secret",
	};

	function setup() {
		const app = Object.assign(new App(), {
			loadLocalStorage: () => null,
			saveLocalStorage: () => {},
		});
		const plugin = new NoteTweet(app, { id: "notetweet" } as never);
		vi.spyOn(plugin, "loadData").mockResolvedValue({
			...credentials,
			accounts: [{ id: "work", name: "Work" }],
			defaultAccountId: "work",
			scheduling: { password: "scheduler" },
		});
		const save = vi.spyOn(plugin, "saveData").mockResolvedValue();
		return { app, plugin, save };
	}

	it("strips only verified values and connects the new account without replacing the default", async () => {
		const { app, plugin, save } = setup();
		await plugin.onload();
		const data = save.mock.lastCall?.[0];
		expect(data, "plaintext credentials survived plugin load").not.toHaveProperty("apiKey");
		expect(data.scheduling).not.toHaveProperty("password");
		expect(data.defaultAccountId).toBe("work");
		expect(data.accounts).toHaveLength(2);
		expect(app.secretStorage.listSecrets().map((id) => app.secretStorage.getSecret(id))).toContain(
			"scheduler",
		);
		const client = plugin.accountClient(data.accounts[1].id);
		expect(client["client"]["credentials"]).toEqual({
			consumerKey: credentials.apiKey,
			consumerSecret: credentials.apiSecret,
			accessToken: credentials.accessToken,
			accessTokenSecret: credentials.accessTokenSecret,
		});
	});

	it.each(["unavailable", "locked", "throw", "read", "wrong value", "scheduler", "save"])(
		"retains the original data on failure (%s)",
		async (failure) => {
			const { plugin, app, save } = setup();
			if (failure === "save") {
				save.mockResolvedValueOnce().mockRejectedValueOnce(new Error("disk full"));
			} else if (failure === "read") {
				vi.spyOn(app.secretStorage, "getSecret").mockImplementation((id) => {
					if (id.startsWith("notetweet-account-")) throw new Error("locked");
					return null;
				});
			} else if (failure === "unavailable") {
				Reflect.deleteProperty(app, "secretStorage");
			} else if (failure === "locked") {
				Object.defineProperty(app, "secretStorage", {
					get() {
						throw new Error("locked");
					},
				});
			} else {
				const setSecret = app.secretStorage.setSecret.bind(app.secretStorage);
				vi.spyOn(app.secretStorage, "setSecret").mockImplementation((id, value) => {
					if (id.endsWith("api-secret") && failure === "throw") throw new Error("locked");
					if (id.endsWith("access-token-secret") && failure === "wrong value") value = "truncated";
					if (id.endsWith("password") && failure === "scheduler") return;
					setSecret(id, value);
				});
			}
			await plugin.onload();
			await plugin.saveSettings();
			expect(save.mock.lastCall?.[0]).toMatchObject({
				...credentials,
				accounts: [{ id: "work", name: "Work" }],
				scheduling: { password: "scheduler" },
			});
		},
	);
});

describe("notetweet:preview", () => {
	it("reads the active note, splits at the weighted limit and validates marked posts", async () => {
		const app = new App();
		const content = "界".repeat(141);
		const note = await app.vault.create("note.md", content);
		const activeFile = vi.spyOn(app.workspace, "getActiveFile").mockReturnValue(note);
		const read = vi.spyOn(app.vault, "read");
		const plugin = new NoteTweet(app, { id: "notetweet" } as never);
		await plugin.onload();
		const registered = (app as unknown as StubApp).cliHandlers.get("notetweet:preview");
		expect(registered).toBeDefined();
		const preview = registered!.handler;

		expect(JSON.parse(await preview({}))).toEqual({
			valid: true,
			posts: [
				{ text: "界".repeat(140), weightedLength: 280, valid: true },
				{ text: "界", weightedLength: 2, valid: true },
			],
		});

		await app.vault.modify(note, `THREAD START\n${content}\nTHREAD END`);
		expect(JSON.parse(await preview({ thread: "true" }))).toEqual({
			valid: false,
			posts: [{ text: content, weightedLength: 282, valid: false }],
		});

		await app.vault.modify(note, "THREAD START\nunfinished");
		expect(JSON.parse(await preview({ thread: "true" })).error).toContain("THREAD END");
		expect(JSON.parse(await preview({ path: "missing.md" })).error).toContain("Markdown");

		activeFile.mockReturnValue(new TExternalFile("outside.md", "/tmp/outside.md") as never);
		expect(JSON.parse(await preview({})).error).toContain("Markdown");
		expect(read).toHaveBeenCalledTimes(3);

		plugin.unload();
		expect((app as unknown as StubApp).cliHandlers.has("notetweet:preview")).toBe(false);
	});
});
