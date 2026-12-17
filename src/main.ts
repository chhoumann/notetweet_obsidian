import { type Editor, MarkdownView, Notice, Plugin } from "obsidian";
import { previewNote } from "./preview";
import { isVaultFile } from "./vaultFiles";
import type { PostedTweet } from "./xApi";
import {
	createAccount,
	DEFAULT_SETTINGS,
	normalizeAccountSettings,
	type NoteTweetSettings,
} from "./settings";
import { NoteTweetSettingsTab } from "./settingsTab";
import { type ThreadPostResult, TwitterClient, xClient } from "./twitter";
import { SelfHostedScheduler } from "./scheduler";
import { ComposeTweetModal } from "./Modals/ComposeTweetModal";
import { TweetsPostedModal } from "./Modals/TweetsPostedModal";
import { log } from "./log";
import { importDraft, importSelection } from "./media";
import {
	MAX_LONG_POST_LENGTH,
	MAX_TWEET_LENGTH,
	type ComposeResult,
	parseThread,
	type ScheduledTweet,
	type TweetDraft,
} from "./tweet";
import {
	clearFixedTwitterSecrets,
	type LegacyCredentialData,
	legacyCredentialsPresent,
	hasTwitterCredentials,
	legacyCredentialsEncrypted,
	type MigratableCredentials,
	readLegacyCredentials,
	storeCredentials,
	stripLegacyCredentials,
	assignSchedulerPasswordKey,
	resolveSchedulerPassword,
	stageFixedSecretMigration,
} from "./migration";
import {
	hasSecretStorage,
	hasCompleteCredentials,
	getAccountCredentials,
	type TwitterCredentials,
} from "./secrets";

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

export default class NoteTweet extends Plugin {
	settings!: NoteTweetSettings;
	scheduler: SelfHostedScheduler | null = null;

	async onload(): Promise<void> {
		await this.loadSettings();
		if (assignSchedulerPasswordKey(this.settings)) {
			await this.saveSettings();
		}
		if (hasSecretStorage(this.app)) {
			try {
				const migrated = stageFixedSecretMigration(this.app, this.settings);
				if (migrated) {
					await this.saveSettings();
					clearFixedTwitterSecrets(this.app);
					new Notice(`NoteTweet: existing credentials moved to the ${migrated.name} account.`);
				}
			} catch {
				log.error("Could not finish moving existing secrets. Reload NoteTweet to retry.");
			}
		}
		const legacy = this.legacyData();
		if (legacyCredentialsPresent(legacy)) {
			if (legacyCredentialsEncrypted(legacy)) {
				log.warning("Open settings to unlock and migrate your Secure Mode credentials.");
			} else {
				await this.migrateCredentials(await readLegacyCredentials(legacy));
			}
		}
		this.refreshScheduler();

		this.addCommand({
			id: "post-tweet",
			name: "Post tweet",
			callback: () => void this.composeAndPost(),
		});
		this.addCommand({
			id: "post-selected-as-tweet",
			name: "Post selection as tweet",
			editorCallback: (editor) => void this.postSelection(editor),
		});
		this.addCommand({
			id: "post-file-as-thread",
			name: "Post file as thread",
			callback: () => void this.postFileAsThread(),
		});

		this.registerCliHandler(
			"notetweet:preview",
			"Preview a note as X posts with weighted lengths (JSON). Never posts.",
			{
				path: { value: "<path>", description: "Vault Markdown path (defaults to the active note)" },
				thread: { description: "Validate a marked thread without splitting its posts" },
			},
			(params) => previewNote(this.app, params),
		);
		this.addSettingTab(new NoteTweetSettingsTab(this.app, this));
	}

	async migrateCredentials(credentials: MigratableCredentials): Promise<void> {
		const settings = this.settings;
		const account = hasTwitterCredentials(credentials)
			? createAccount(settings.accounts.length === 0 ? "Default" : "Imported account")
			: undefined;
		try {
			storeCredentials(this.app, settings, account?.id, credentials);
			// Keep the loaded data intact until the verified copy is committed.
			const next = { ...settings, scheduling: { ...settings.scheduling } };
			if (account) {
				next.accounts = [...settings.accounts, account];
				next.defaultAccountId ||= account.id;
			}
			stripLegacyCredentials(next);
			await this.saveData(next);
			this.settings = next;
		} catch {
			log.error("Credentials remain in plugin data. Retry migration in settings.");
			return;
		}
		new Notice(
			account
				? `NoteTweet: credentials moved to the ${account.name} account.`
				: "NoteTweet: scheduler password moved to secret storage.",
		);
	}

	async loadSettings(): Promise<void> {
		const loaded = ((await this.loadData()) ?? {}) as Record<string, unknown>;
		this.settings = Object.assign({}, DEFAULT_SETTINGS, loaded);
		this.settings.accounts = Array.isArray(loaded.accounts)
			? (loaded.accounts as NoteTweetSettings["accounts"])
			: [];
		this.settings.scheduling = Object.assign(
			{},
			DEFAULT_SETTINGS.scheduling,
			this.settings.scheduling,
		);
		normalizeAccountSettings(this.settings);
	}

	async saveSettings(): Promise<void> {
		await this.saveData(this.settings);
	}

	accountClient(accountId: string): TwitterClient | null {
		const account = this.settings.accounts.find(({ id }) => id === accountId);
		if (!account) return null;
		const credentials = getAccountCredentials(this.app, accountId, account.secretIds);
		if (!hasCompleteCredentials(credentials)) return null;
		const limit = this.settings.autoSplitTweets ? MAX_TWEET_LENGTH : MAX_LONG_POST_LENGTH;
		return new TwitterClient(this.app, xClient(credentials), limit);
	}

	/** Check decrypted values before replacing the only copy of encrypted credentials. */
	async validateLegacyCredentials(credentials: TwitterCredentials): Promise<boolean> {
		if (!hasCompleteCredentials(credentials)) return false;
		try {
			await xClient(credentials).me();
			return true;
		} catch {
			return false;
		}
	}

	/** Rebuild the scheduler from current settings, or clear it when disabled. */
	refreshScheduler(): void {
		const { enabled, url } = this.settings.scheduling;
		if (!enabled || !url) {
			this.scheduler = null;
			return;
		}
		const password = resolveSchedulerPassword(this.app, this.settings);
		this.scheduler = new SelfHostedScheduler(url, password);
	}

	/** The persisted settings viewed as the legacy shape, for migration reads. */
	legacyData(): LegacyCredentialData {
		return this.settings as unknown as LegacyCredentialData;
	}

	private currentSelection(): string | null {
		const editor = this.app.workspace.getActiveViewOfType(MarkdownView)?.editor;
		return editor?.somethingSelected() ? editor.getSelection() : null;
	}

	private async composeAndPost(): Promise<void> {
		const selection = this.currentSelection();
		if (!selection) return this.compose();

		const source = this.app.workspace.getActiveFile()?.path ?? "";
		try {
			const drafts = importSelection(
				selection,
				(path) => this.app.metadataCache.getFirstLinkpathDest(path, source),
				this.settings.autoSplitTweets,
			);
			await this.compose(drafts);
		} catch (error) {
			log.warning(errorMessage(error));
		}
	}

	private async compose(
		initialContent?: TweetDraft[],
		lastPostedId?: string,
		selectedAccountId = this.settings.defaultAccountId,
	): Promise<void> {
		await ComposeTweetModal.compose(this.app, {
			initialContent,
			lastPostedId,
			autoSplit: this.settings.autoSplitTweets,
			accounts: this.settings.accounts,
			selectedAccountId,
			send: (result) => this.send(result),
			schedule: this.settings.scheduling.enabled
				? (content, at) => this.schedule(content, at)
				: undefined,
		});
	}

	private async send({
		content,
		accountId,
		lastPostedId,
	}: ComposeResult): Promise<ThreadPostResult | null> {
		const client = this.clientForAccount(accountId);
		if (!client) return null;

		const result = await client.postThread(content, lastPostedId);
		const { posted, error } = result;
		if (result.status === "partial") {
			log.error(
				posted.length > 0
					? `Posted ${posted.length} of ${content.length}, the rest failed: ${error}`
					: `Failed to post tweet: ${error}`,
			);
			// Undo removes this attempt's prefix. Only advance the reply target if it stays live.
			if (posted.length && (await this.showPosted(posted, client))) return null;
		} else {
			void this.showPosted(posted, client);
		}
		return result;
	}

	private async postSelection(editor: Editor): Promise<void> {
		if (!editor.somethingSelected()) {
			log.warning("Nothing is selected.");
			return;
		}
		const client = this.clientForAccount(this.settings.defaultAccountId);
		if (!client) return;

		try {
			const source = this.app.workspace.getActiveFile()?.path ?? "";
			const draft = importDraft(editor.getSelection(), (path) =>
				this.app.metadataCache.getFirstLinkpathDest(path, source),
			);
			const posted = await client.postTweet(draft);
			await this.showPosted([posted], client);
		} catch (error) {
			log.error(`Failed to post tweet: ${errorMessage(error)}`);
		}
	}

	private async postFileAsThread(): Promise<void> {
		const file = this.app.workspace.getActiveFile();
		if (!isVaultFile(file) || file.extension !== "md") {
			log.warning("Open a Markdown note in this vault first.");
			return;
		}

		let content: TweetDraft[];
		try {
			content = parseThread(await this.app.vault.read(file)).map((text) =>
				importDraft(text, (path) => this.app.metadataCache.getFirstLinkpathDest(path, file.path)),
			);
		} catch (error) {
			log.warning(`Could not parse a thread in ${file.name}: ${errorMessage(error)}`);
			return;
		}

		const accountId = this.settings.defaultAccountId;
		const result = await this.send({ content, accountId });
		if (result?.status === "partial" && result.posted.length) {
			await this.compose(result.remaining, result.lastPostedId, accountId);
		}
	}

	private async schedule(content: string[], postAt: number): Promise<boolean> {
		this.refreshScheduler();
		if (!this.scheduler) {
			new Notice("Set a scheduler URL in settings first.");
			return false;
		}

		const tweet: ScheduledTweet = {
			id: crypto.randomUUID(),
			content,
			postat: postAt,
		};
		try {
			await this.scheduler.scheduleTweet(tweet);
			return true;
		} catch (error) {
			log.error(`Failed to schedule tweet: ${errorMessage(error)}`);
			return false;
		}
	}

	private clientForAccount(accountId: string | undefined): TwitterClient | null {
		if (!accountId) {
			new Notice("NoteTweet: add an X account in settings first.");
			return null;
		}
		const client = this.accountClient(accountId);
		if (client) return client;
		new Notice("NoteTweet: that X account is not connected. Check its credentials in settings.");
		return null;
	}

	/** Returns true only when the user successfully undid these posts. */
	private async showPosted(posts: PostedTweet[], client: TwitterClient): Promise<boolean> {
		if (!posts.length) return false;
		try {
			const modal = new TweetsPostedModal(this.app, posts, client);
			modal.open();
			await modal.waitForClose;
			if (modal.userDeletedTweets) return true;
			if (this.settings.postTweetTag) {
				for (const post of posts) await this.appendTweetTag(post.data.text);
			}
		} catch (error) {
			log.error(`Posted, but could not finish up: ${errorMessage(error)}`);
		}
		return false;
	}

	private async appendTweetTag(text: string): Promise<void> {
		const file = this.app.workspace.getActiveFile();
		if (!isVaultFile(file) || file.extension !== "md") return;
		const trimmed = text.trim();
		await this.app.vault.process(file, (data) =>
			data.replace(trimmed, `${trimmed} ${this.settings.postTweetTag}`),
		);
	}
}
