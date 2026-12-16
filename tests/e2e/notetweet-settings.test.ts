import { describe, expect, test } from "vitest";
import {
	createNoteTweetE2EHarness,
	PLUGIN_ID,
	RELOAD_OPTIONS,
	WAIT_OPTS,
	waitForNoteTweetReady,
} from "./harness";

const getContext = createNoteTweetE2EHarness("notetweet-settings");

/** The pre-modernization credential shape older builds persisted in data.json. */
interface NoteTweetLegacyData {
	apiKey: string;
	apiSecret: string;
	accessToken: string;
	accessTokenSecret: string;
	postTweetTag: string;
	autoSplitTweets: boolean;
	scheduling: { enabled: boolean; url: string };
}

type SettingsSnapshot = {
	found: boolean;
	headings: string[];
	migrationVisible: boolean;
	defaultOptions: Record<string, string>;
};

// Reads the live declarative settings tab (via app.setting.pluginTabs, which is
// populated at load without opening the settings UI) and reports its group
// headings plus whether the "Migrate credentials" group's visibility predicate
// currently resolves true. Non-throwing so it is safe to poll during a reload.
const SETTINGS_SNAPSHOT = `
	(() => {
		const tab = app.setting.pluginTabs.find((t) => t.id === ${JSON.stringify(PLUGIN_ID)});
		if (!tab) return { found: false, headings: [], migrationVisible: false, defaultOptions: {} };
		const definitions = tab.getSettingDefinitions();
		const groupVisible = (group) =>
			typeof group.visible === "function"
				? Boolean(group.visible())
				: group.visible !== false;
		const migration = definitions.find(
			(group) => group.heading === "Migrate credentials",
		);
		const accounts = definitions.find((group) => group.heading === "X accounts");
		const defaultAccount = accounts?.items?.find((item) => item.name === "Default account");
		return {
			found: true,
			headings: definitions.map((group) => group.heading),
			migrationVisible: migration ? groupVisible(migration) : false,
			defaultOptions: defaultAccount?.control?.options ?? {},
		};
	})()
`;

describe("NoteTweet settings tab", () => {
	test("renders the credential, posting, and scheduling groups and hides migration with clean data", async () => {
		const { obsidian } = getContext();

		const snapshot =
			await obsidian.dev.evalJson<SettingsSnapshot>(SETTINGS_SNAPSHOT);

		expect(snapshot.found).toBe(true);
		expect(snapshot.headings).toContain("X accounts");
		expect(snapshot.headings).toContain("Posting");
		expect(snapshot.headings).toContain("Scheduling");
		// The migration group is always part of the definitions; with no legacy
		// credentials its visibility predicate must resolve false so it never
		// renders. This distinguishes "present but hidden" from "absent".
		expect(snapshot.headings).toContain("Migrate credentials");
		expect(snapshot.migrationVisible).toBe(false);
		expect(snapshot.defaultOptions).toEqual({});
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	test("renders named account groups, default choices, and each connection status", async () => {
		const { obsidian, plugin } = getContext();
		await plugin.updateDataAndReload(
			() => ({
				accounts: [
					{ id: "personal", name: "Personal" },
					{ id: "work", name: "Work" },
				],
				defaultAccountId: "work",
				postTweetTag: "",
				autoSplitTweets: true,
				scheduling: { enabled: false, url: "" },
			}),
			RELOAD_OPTIONS,
		);

		const snapshot =
			await obsidian.dev.evalJson<SettingsSnapshot>(SETTINGS_SNAPSHOT);
		expect(snapshot.headings).toContain("Personal");
		expect(snapshot.headings).toContain("Work");
		expect(snapshot.defaultOptions).toEqual({ personal: "Personal", work: "Work" });

		// The connection status is the row's description, not squeezed beside Test.
		const connection = await obsidian.dev.evalJson<{ desc: string; control: string }>(
			`(() => {
				app.setting.open();
				app.setting.openTabById(${JSON.stringify(PLUGIN_ID)});
				try {
					const row = [...document.querySelectorAll(".setting-item")].find(
						(item) => item.querySelector(".setting-item-name")?.textContent === "Connection",
					);
					if (!row) throw new Error("No Connection row in the NoteTweet settings tab.");
					return {
						desc: row.querySelector(".setting-item-description").textContent,
						control: row.querySelector(".setting-item-control").textContent,
					};
				} finally {
					app.setting.close();
				}
			})()`,
		);
		expect(connection).toEqual({ desc: "Not checked.", control: "Test" });
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	test("links a native secret by ID and keeps it when removing the account", async () => {
		const { obsidian, plugin } = getContext();
		await plugin.updateDataAndReload(
			() => ({
				accounts: [{ id: "personal", name: "Personal" }],
				defaultAccountId: "personal",
			}),
			RELOAD_OPTIONS,
		);
		try {
			const controls = await obsidian.dev.evalJson<string[]>(`(() => {
				app.secretStorage.setSecret("nt-test-shared", "fixture-shared-value");
				app.setting.open();
				app.setting.openTabById("notetweet");
				const labels = ["API key", "API secret", "Access token", "Access token secret"];
				const rows = [...document.querySelectorAll(".setting-item")].filter(
					el => labels.includes(el.querySelector(".setting-item-name")?.textContent));
				const buttons = rows.map(row => row.querySelector("button"));
				const names = buttons.map(button => button.textContent);
				buttons[0].click();
				[...document.querySelectorAll(".suggestion-secret-key")]
					.find(el => el.textContent.startsWith("nt-test-shared")).click();
				document.querySelector(".mod-secret button.mod-cta").click();
				return names;
			})()`);
			expect(controls).toEqual(["Link...", "Link...", "Link...", "Link..."]);
			await obsidian.waitFor(
				() =>
					obsidian.dev.evalJsonAsync<boolean>(`(async () => {
					const data = await app.plugins.plugins.notetweet.loadData();
					return data.accounts[0].secretIds?.apiKey === "nt-test-shared" &&
						!JSON.stringify(data).includes("fixture-shared-value");
				})()`),
				{ ...WAIT_OPTS, message: "Secret picker did not persist just the key ID." },
			);
			const removal = await obsidian.dev.evalJson<string>(`(() => {
				const remove = [...document.querySelectorAll("button")].find(el => el.textContent === "Remove");
				remove.click();
				document.querySelector(".modal-button-container .mod-cancel").click();
				if (!app.plugins.plugins.notetweet.settings.accounts.length) return "removed on cancel";
				remove.click();
				const modal = [...document.querySelectorAll(".modal")].at(-1);
				const title = modal.querySelector(".modal-title").textContent;
				modal.querySelector("button.mod-destructive").click();
				return title;
			})()`);
			expect(removal).toBe('Remove the X account "Personal"?');
			await obsidian.waitFor(
				() =>
					obsidian.dev.evalJsonAsync<boolean>(`(async () =>
					(await app.plugins.plugins.notetweet.loadData()).accounts.length === 0)()`),
				{ ...WAIT_OPTS, message: "Confirmed account removal did not persist." },
			);
			expect(
				await obsidian.dev.evalJson<string>('app.secretStorage.getSecret("nt-test-shared")'),
			).toBe("fixture-shared-value");
		} finally {
			await obsidian.dev.evalJson<boolean>(`(() => {
				app.setting.close();
				app.secretStorage.setSecret("nt-test-shared", "");
				return true;
			})()`);
		}
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	const credentials = {
		apiKey: "fixture-key",
		apiSecret: "fixture-secret",
		accessToken: "fixture-token",
		accessTokenSecret: "fixture-token-secret",
	};
	const legacy: NoteTweetLegacyData = {
		...credentials,
		postTweetTag: "#posted",
		autoSplitTweets: false,
		scheduling: { enabled: false, url: "" },
	};

	test("automatically moves plaintext into four secrets and signs with them after reload", async () => {
		const { obsidian, plugin } = getContext();
		await plugin.updateDataAndReload(() => legacy, RELOAD_OPTIONS);
		const data = await obsidian.dev.evalJsonAsync<Record<string, unknown>>(
			"app.plugins.plugins.notetweet.loadData()",
		);
		expect(data, "plaintext API key survived an automatic import").not.toHaveProperty("apiKey");
		for (const [field, value] of Object.entries(credentials)) {
			expect(data).not.toHaveProperty(field);
			expect(JSON.stringify(data)).not.toContain(value);
		}
		expect(data).toMatchObject({ postTweetTag: "#posted", autoSplitTweets: false });
		expect(data.accounts).toEqual([{ id: expect.any(String), name: "Default" }]);
		await plugin.reload(RELOAD_OPTIONS);
		// Intercept only the HTTP transport. The plugin resolves the account and
		// the real X client signs a /users/me request with the stored secrets.
		const result = await obsidian.dev.evalJsonAsync<{
			values: string[];
			accounts: number;
			connected: boolean;
			keys: Record<string, string>;
			header: string;
		}>(`(async () => {
			const p = app.plugins.plugins.notetweet;
			const id = p.settings.defaultAccountId;
			const ids = ["api-key","api-secret","access-token","access-token-secret"]
				.map(suffix => "notetweet-account-" + id + "-" + suffix);
			const proto = Object.getPrototypeOf(await p.connectAccount(""));
			const connect = proto.connect;
			let header;
			proto.connect = function(credentials) {
				this.request = async req => {
					if (req.url === "https://api.x.com/2/users/me") header = req.headers.Authorization;
					return {status:200,json:{data:{id:"1",name:"Test",username:"test"}}};
				};
				return connect.call(this, credentials);
			};
			try {
				const client = await p.connectAccount(id);
				return { values: ids.map(key => app.secretStorage.getSecret(key)),
					accounts:p.settings.accounts.length, connected:client.isConnected,
					keys:client.client?.credentials, header };
			} finally {
				proto.connect = connect;
				for (const key of ids) app.secretStorage.setSecret(key, "");
			}
		})()`);
		expect(result.values).toEqual(Object.values(credentials));
		expect(result.accounts).toBe(1);
		expect(result.connected).toBe(true);
		expect(result.keys).toEqual({
			consumerKey: credentials.apiKey,
			consumerSecret: credentials.apiSecret,
			accessToken: credentials.accessToken,
			accessTokenSecret: credentials.accessTokenSecret,
		});
		expect(result.header).toContain('oauth_consumer_key="fixture-key"');
		expect(result.header).toContain('oauth_token="fixture-token"');
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	test("keeps plaintext on disk when Secret Storage silently drops a write, including manual retry", async () => {
		const { obsidian, plugin } = getContext();
		try {
			await obsidian.dev.evalJson<boolean>(`(() => {
				const s = app.secretStorage;
				window.__ntSetSecret = s.setSecret;
				s.setSecret = () => {};
				return true;
			})()`);
			await plugin.updateDataAndReload(() => legacy, RELOAD_OPTIONS);
			const snapshot = await obsidian.dev.evalJson<SettingsSnapshot>(SETTINGS_SNAPSHOT);
			expect(snapshot.migrationVisible).toBe(true);
			const data = await obsidian.dev.evalJsonAsync<unknown>(`(async () => {
				await app.setting.pluginTabs.find(t => t.id === "notetweet").migrate();
				return app.plugins.plugins.notetweet.loadData();
			})()`);
			expect(data, "a dropped write destroyed the legacy credentials").toMatchObject({
				...credentials,
				accounts: [],
			});
		} finally {
			await obsidian.dev.evalJson<boolean>(`(() => {
				app.secretStorage.setSecret = window.__ntSetSecret;
				delete window.__ntSetSecret;
				return true;
			})()`);
		}
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	// Secure Mode ciphertexts of "ak", "as", "at" and "ats", encrypted with
	// `openssl enc -aes-256-cbc -md md5 -pass pass:migration-pass`.
	const secureModeData = {
		apiKey: "U2FsdGVkX19ytuAALII+VARJip+9yIw0ip0GiORnltg=",
		apiSecret: "U2FsdGVkX1+TZdVBuf1wMOx6ba7NZ6zle/rMK0y93uc=",
		accessToken: "U2FsdGVkX1+m6hSg59TOht37qR7SixRkfkm70lMzyLk=",
		accessTokenSecret: "U2FsdGVkX18Zxe2F4wfkFY6dcq2wB174ct0VJs5AhcQ=",
		secureMode: true,
		accounts: [],
		defaultAccountId: "",
		postTweetTag: "",
		autoSplitTweets: true,
		scheduling: { enabled: false, url: "" },
	};

	// Runs the "Migrate now" flow and answers the Secure Mode password prompt.
	// Credential verification is stubbed so the flow never calls X.
	const runSecureModeMigration = (password: string) => `
		(async () => {
			const plugin = app.plugins.plugins.${PLUGIN_ID};
			plugin.verifyCredentials = async () => true;
			const tab = app.setting.pluginTabs.find((t) => t.id === ${JSON.stringify(PLUGIN_ID)});
			const migration = tab.migrate();
			let input = null;
			for (let i = 0; i < 100 && !input; i++) {
				await new Promise((resolve) => window.setTimeout(resolve, 50));
				input = document.querySelector('.modal input[type="password"]');
			}
			if (!input) throw new Error("Secure Mode password prompt did not open.");
			input.value = ${JSON.stringify(password)};
			input.dispatchEvent(new Event("input"));
			input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter" }));
			const suffixes = ["api-key", "api-secret", "access-token", "access-token-secret"];
			const secretId = (suffix) => "notetweet-account-" + plugin.settings.accounts[0]?.id + "-" + suffix;
			try {
				await migration;
				const values = plugin.settings.accounts.length
					? Object.fromEntries(
						["apiKey", "apiSecret", "accessToken", "accessTokenSecret"].map((field, i) => [field, app.secretStorage.getSecret(secretId(suffixes[i]))]),
					)
					: {};
				return {
					accounts: plugin.settings.accounts.length,
					values,
					notices: [...document.querySelectorAll(".notice")].map((el) => el.textContent),
				};
			} finally {
				if (plugin.settings.accounts.length) for (const suffix of suffixes) app.secretStorage.setSecret(secretId(suffix), "");
			}
		})()
	`;

	type SecureModeResult = {
		accounts: number;
		values: Record<string, string | null>;
		notices: string[];
	};

	test("migrates Secure Mode credentials after the password prompt", async () => {
		const { obsidian, plugin } = getContext();
		await plugin.updateDataAndReload(() => secureModeData, RELOAD_OPTIONS);
		await waitForNoteTweetReady(obsidian);

		const result = await obsidian.dev.evalJsonAsync<SecureModeResult>(
			runSecureModeMigration("migration-pass"),
		);

		expect(result.accounts).toBe(1);
		expect(result.values).toEqual({
			apiKey: "ak",
			apiSecret: "as",
			accessToken: "at",
			accessTokenSecret: "ats",
		});
		expect(await obsidian.dev.runtimeErrors()).toEqual([]);
	});

	test("refuses a wrong Secure Mode password without creating an account", async () => {
		const { obsidian, plugin } = getContext();
		await plugin.updateDataAndReload(() => secureModeData, RELOAD_OPTIONS);
		await waitForNoteTweetReady(obsidian);

		const result = await obsidian.dev.evalJsonAsync<SecureModeResult>(
			runSecureModeMigration("wrong password"),
		);

		expect(result.accounts).toBe(0);
		expect(result.notices.join("\n")).toContain("Could not decrypt");
	});

	test("migrates the four fixed secrets into one named account and clears the old keys", async () => {
		const { obsidian, plugin } = getContext();
		const oldIds = {
			apiKey: "notetweet-api-key",
			apiSecret: "notetweet-api-secret",
			accessToken: "notetweet-access-token",
			accessTokenSecret: "notetweet-access-token-secret",
		};
		const newIds = Object.fromEntries(
			Object.entries({
				apiKey: "api-key",
				apiSecret: "api-secret",
				accessToken: "access-token",
				accessTokenSecret: "access-token-secret",
			}).map(([field, suffix]) => [
				field,
				`notetweet-account-migrated-account-${suffix}`,
			]),
		);
		const values = {
			apiKey: "migration-ak",
			apiSecret: "migration-as",
			accessToken: "migration-at",
			accessTokenSecret: "migration-ats",
		};

		try {
			await obsidian.dev.evalJson<boolean>(
				`(() => {
					const ids = ${JSON.stringify(oldIds)};
					const values = ${JSON.stringify(values)};
					for (const key of Object.keys(ids)) app.secretStorage.setSecret(ids[key], values[key]);
					return true;
				})()`,
			);
			await plugin.updateDataAndReload(
				() => ({
					accounts: [],
					defaultAccountId: "",
					postTweetTag: "",
					autoSplitTweets: true,
					scheduling: { enabled: false, url: "" },
				}),
				RELOAD_OPTIONS,
			);

			const result = await obsidian.dev.evalJson<{
				accounts: { id: string; name: string }[];
				defaultAccountId: string;
				oldValues: Record<string, string | null>;
				newValues: Record<string, string | null>;
			}>(
				`(() => {
					const plugin = app.plugins.plugins.${PLUGIN_ID};
					const oldIds = ${JSON.stringify(oldIds)};
					const newIds = ${JSON.stringify(newIds)};
					return {
						accounts: plugin.settings.accounts,
						defaultAccountId: plugin.settings.defaultAccountId,
						oldValues: Object.fromEntries(Object.entries(oldIds).map(([key, id]) => [key, app.secretStorage.getSecret(id)])),
						newValues: Object.fromEntries(Object.entries(newIds).map(([key, id]) => [key, app.secretStorage.getSecret(id)])),
					};
				})()`,
			);

			expect(result.accounts).toEqual([
				{ id: "migrated-account", name: "Default" },
			]);
			expect(result.defaultAccountId).toBe("migrated-account");
			expect(result.newValues).toEqual(values);
			expect(Object.values(result.oldValues).every((value) => value === "")).toBe(
				true,
			);
		} finally {
			await obsidian.dev.evalJson<boolean>(
				`(() => {
					for (const id of [...Object.values(${JSON.stringify(oldIds)}), ...Object.values(${JSON.stringify(newIds)})]) app.secretStorage.setSecret(id, "");
					return true;
				})()`,
			);
		}
	});
});
