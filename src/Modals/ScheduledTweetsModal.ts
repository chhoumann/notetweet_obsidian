import { type App, Modal, SettingGroup } from "obsidian";
import { confirmRemoval } from "./confirmRemoval";
import { log } from "../log";
import type { Scheduler } from "../scheduler";
import type { ScheduledTweet } from "../tweet";
import { formatDateTime } from "../datetime";
import { promptForDateTime } from "./DateTimePromptModal";
import { ComposeTweetModal } from "./ComposeTweetModal";

/** Lists the tweets held by the scheduler and manages them (delete/reschedule/edit). */
export class ScheduledTweetsModal extends Modal {
	constructor(
		app: App,
		private readonly scheduler: Scheduler,
	) {
		super(app);
	}

	async onOpen(): Promise<void> {
		await this.render();
	}

	private async render(): Promise<void> {
		const { contentEl } = this;
		contentEl.empty();
		contentEl.addClass("postTweetModal");

		let tweets: ScheduledTweet[];
		try {
			tweets = await this.scheduler.getScheduledTweets();
		} catch (error) {
			log.error(`Could not load scheduled tweets: ${error}`);
			this.close();
			return;
		}

		this.setTitle(`Scheduled tweets (${tweets.length})`);

		if (tweets.length === 0) {
			contentEl.createEl("p", { text: "No scheduled tweets. Go write some!" });
			return;
		}

		const container = contentEl.createDiv({ cls: "scheduledTweetsContainer" });
		for (const tweet of tweets) this.renderRow(tweet, container);
	}

	private renderRow(tweet: ScheduledTweet, container: HTMLElement): void {
		const row = container.createDiv({ cls: "scheduledTweet" });
		for (const item of tweet.content) {
			row.createDiv({ cls: "tweetContainer" }).createEl("span", { text: item });
		}
		new SettingGroup(row)
			.addSetting((setting) =>
				setting
					.setName("Scheduled for")
					.addDisplayValue((value) => value.setValue(formatDateTime(tweet.postat))),
			)
			.addSetting((setting) =>
				setting
					.addButton((button) =>
						button
							.setButtonText("Delete")
							.setDestructive()
							.onClick(() =>
								confirmRemoval(this.app, "Delete this scheduled post?", "Delete", () =>
									this.deleteTweet(tweet),
								),
							),
					)
					.addButton((button) =>
						button.setButtonText("Reschedule").onClick(() => this.reschedule(tweet)),
					)
					.addButton((button) =>
						button
							.setButtonText("Edit")
							.setCta()
							.onClick(() => this.editTweet(tweet)),
					),
			);
	}

	private async deleteTweet(tweet: ScheduledTweet): Promise<void> {
		try {
			await this.scheduler.deleteScheduledTweet(tweet);
			await this.render();
		} catch (error) {
			log.error(`Could not delete scheduled tweet: ${error}`);
		}
	}

	private async reschedule(tweet: ScheduledTweet): Promise<void> {
		const postAt = await promptForDateTime(this.app, tweet.postat);
		if (postAt === null) return;

		try {
			await this.scheduler.updateTweet({ ...tweet, postat: postAt });
			await this.render();
		} catch (error) {
			log.error(`Could not reschedule tweet: ${error}`);
		}
	}

	private async editTweet(tweet: ScheduledTweet): Promise<void> {
		const result = await ComposeTweetModal.compose(this.app, {
			initialContent: tweet.content.map((text) => ({ text, attachments: [] })),
			submitLabel: "Update",
			autoSplit: false,
		});
		if (!result) return;

		try {
			await this.scheduler.updateTweet({
				...tweet,
				content: result.content.map((draft) => draft.text),
			});
			await this.render();
		} catch (error) {
			log.error(`Could not update tweet: ${error}`);
		}
	}

	onClose(): void {
		this.contentEl.empty();
	}
}
