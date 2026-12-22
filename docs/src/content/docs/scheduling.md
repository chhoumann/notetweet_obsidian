---
title: Scheduling
slug: scheduling
description: Send posts later through a scheduler server you run, and manage scheduled posts from Obsidian.
---

NoteTweet can hand a post to a scheduler, which publishes it at the time you pick.
**You need to run that scheduler yourself.** NoteTweet doesn't include one, and Obsidian can't post while it's closed. If you don't run a server, skip this page.

## Schedule a post

With [scheduling set up](#turn-on-scheduling), the composer gets a **Schedule** button.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-schedule-phone.webp" width="366" height="391"><img src="/screenshots/composer-schedule.webp" alt="The composer with a Schedule button next to Post and the note Scheduled posts use the scheduler's posting identity." width="640" height="388" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-schedule-phone-dark.webp" width="366" height="391"><img src="/screenshots/composer-schedule-dark.webp" alt="The composer with a Schedule button next to Post and the note Scheduled posts use the scheduler's posting identity." width="640" height="388" loading="lazy" decoding="async" class="shot modal"></picture>

1. Write your post or thread in the composer.
2. Select **Schedule** and pick a date and time.
3. Select **Schedule** again.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/schedule-time-phone.webp" width="366" height="151"><img src="/screenshots/schedule-time.webp" alt="The Schedule post window with a date and time field and a Schedule button." width="400" height="151" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/schedule-time-phone-dark.webp" width="366" height="151"><img src="/screenshots/schedule-time-dark.webp" alt="The Schedule post window with a date and time field and a Schedule button." width="400" height="151" loading="lazy" decoding="async" class="shot modal"></picture>

Scheduled posts are text only. **Schedule** fades and stops working while a post has an image.
They also go out from whichever X account your scheduler uses, not the one in **Post from**.

## Change or cancel a scheduled post

Open **Settings → NoteTweet** and select **Open** next to **Scheduled tweets**.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/scheduled-tweets-phone.webp" width="366" height="334"><img src="/screenshots/scheduled-tweets.webp" alt="The Scheduled tweets window with one post, its time, and the buttons Delete, Reschedule, and Edit." width="560" height="315" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/scheduled-tweets-phone-dark.webp" width="366" height="334"><img src="/screenshots/scheduled-tweets-dark.webp" alt="The Scheduled tweets window with one post, its time, and the buttons Delete, Reschedule, and Edit." width="560" height="315" loading="lazy" decoding="async" class="shot modal"></picture>

**Edit** reopens the text in the composer. It doesn't split or block long posts there, so keep an eye on the counter.

## Turn on scheduling

1. Open **Settings → NoteTweet** and turn on **Enable scheduling**.
2. Set **Scheduler URL** to your server's address without a slash at the end, for example `https://scheduler.example.com`.
3. Set **Scheduler password** to the password your server expects. It's kept in Obsidian's Secret Storage, separately for each vault.

## Run a scheduler

The original [notetweet-scheduler](https://github.com/chhoumann/notetweet-scheduler) is archived. It was built for a free Heroku tier that no longer exists and posts through an old version of X's API, so use it as a reference rather than deploying it.

Any server works if it answers these four requests:

- `POST /scheduleTweet` stores a post. The body is `{ tweet, postAt }`.
- `GET /scheduledTweets` returns an array of the stored posts.
- `POST /updateTweet` replaces a post's text or time. The body is `{ tweet, postAt }`.
- `DELETE /deleteScheduled` deletes a post. The body is `{ tweet }`.

This is what NoteTweet sends when you schedule a two-post thread:

```json
{
	"tweet": {
		"id": "700c8af2-7a95-43f2-b54a-7777f1ac6e62",
		"content": ["First post of the thread", "Second post"],
		"postat": 1799307000000
	},
	"postAt": 1799307000000
}
```

- `content` has one string per post.
- `postat` and `postAt` hold the same time, in milliseconds since 1970. The spelling differs, and `GET /scheduledTweets` has to return `postat`.
- Every request uses HTTP Basic auth with an empty username and your scheduler password.
- Any status from 200 to 299 counts as success.

Serve it over HTTPS, since Basic auth sends the password with every request.
