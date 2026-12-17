import type { App } from "obsidian";
import { isVaultFile } from "./vaultFiles";
import { log } from "./log";
import { imageMime, MAX_MEDIA } from "./media";
import type { TwitterCredentials } from "./secrets";
import { analyzeTweetText } from "./textAnalysis";
import { MAX_TWEET_LENGTH, type TweetDraft } from "./tweet";
import { XApiClient, type HttpRequest, type PostedTweet, type TweetPayload } from "./xApi";

export interface ThreadPostResult {
	status: "complete" | "partial";
	posted: PostedTweet[];
	remaining: TweetDraft[];
	lastPostedId?: string;
	error?: string;
}

export function xClient(credentials: TwitterCredentials, request?: HttpRequest): XApiClient {
	return new XApiClient(
		{
			consumerKey: credentials.apiKey,
			consumerSecret: credentials.apiSecret,
			accessToken: credentials.accessToken,
			accessTokenSecret: credentials.accessTokenSecret,
		},
		request,
	);
}

export class TwitterClient {
	constructor(
		private readonly app: App,
		private readonly client: XApiClient,
		private readonly maxLength = MAX_TWEET_LENGTH,
	) {}

	async verifyCredentials(): Promise<void> {
		await this.client.me();
	}

	async postThread(content: TweetDraft[], lastPostedId?: string): Promise<ThreadPostResult> {
		const posted: PostedTweet[] = [];
		try {
			// Finish all local checks and all uploads before making any post live.
			content.forEach((draft, index) => this.validate(draft, index));
			const payloads: TweetPayload[] = [];
			for (const draft of content) payloads.push(await this.buildTweet(draft));

			for (const payload of payloads) {
				if (lastPostedId) payload.reply = { in_reply_to_tweet_id: lastPostedId };
				const tweet = await this.client.createTweet(payload);
				posted.push(tweet);
				lastPostedId = tweet.data.id;
			}
			return { status: "complete", posted, remaining: [], lastPostedId };
		} catch (error) {
			return {
				status: "partial",
				posted,
				remaining: content.slice(posted.length),
				lastPostedId,
				error: error instanceof Error ? error.message : String(error),
			};
		}
	}

	async postTweet(draft: TweetDraft): Promise<PostedTweet> {
		this.validate(draft, 0);
		return this.client.createTweet(await this.buildTweet(draft));
	}

	async deleteTweets(tweets: { id: string }[]): Promise<boolean> {
		try {
			for (const tweet of tweets) await this.client.deleteTweet(tweet.id);
			return true;
		} catch (error) {
			log.error(`Could not delete tweets: ${error}`);
			return false;
		}
	}

	private validate({ text, attachments }: TweetDraft, index: number): void {
		if (!text.trim() && !attachments.length) throw new Error(`Post ${index + 1} is empty.`);
		if (analyzeTweetText(text).weightedLength > this.maxLength) {
			throw new Error(`Post ${index + 1} is over ${this.maxLength} characters.`);
		}
		if (attachments.length > MAX_MEDIA)
			throw new Error(`Post ${index + 1} has more than ${MAX_MEDIA} images.`);
		for (const file of attachments) {
			if (!isVaultFile(file) || this.app.vault.getFileByPath(file.path) !== file) {
				throw new Error(`Could not find image '${file.path}' in the vault.`);
			}
			if (!imageMime(file.extension)) throw new Error(`Unsupported image: ${file.path}.`);
		}
	}

	private async buildTweet({ text, attachments }: TweetDraft): Promise<TweetPayload> {
		if (!attachments.length) return { text };
		const mediaIds: string[] = [];
		for (const file of attachments) {
			try {
				const data = await this.app.vault.readBinary(file);
				mediaIds.push(await this.client.uploadMedia(data, imageMime(file.extension)!));
			} catch (error) {
				throw new Error(
					`Could not upload '${file.path}': ${error instanceof Error ? error.message : String(error)}`,
				);
			}
		}
		return { text, media: { media_ids: mediaIds } };
	}
}
