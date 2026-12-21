---
title: Scheduling
slug: scheduling
description: Send NoteTweet posts later through a scheduler server you host, and manage scheduled posts from Obsidian.
---

NoteTweet doesn't schedule posts itself.
It hands them to a scheduler server that you run, and that server posts them to X at the chosen time.
Scheduling is optional. Skip this page if you only post right away.

## What the scheduler needs

The original [notetweet-scheduler](https://github.com/chhoumann/notetweet-scheduler) is archived.
It was built for Heroku's free Postgres tier, which no longer exists, and it posts through X API v1.1 rather than the v2 API NoteTweet uses.
Treat it as a reference, not something to deploy as is.

Any server works if it speaks the same HTTP API.
NoteTweet sends every request to your scheduler URL with HTTP Basic auth, an empty username, and your scheduler password:

| Request                   | Body                                            | Purpose                             |
| ------------------------- | ----------------------------------------------- | ----------------------------------- |
| `POST /scheduleTweet`     | `{ "tweet": ScheduledTweet, "postAt": number }` | Schedule a post                     |
| `GET /scheduledTweets`    | none                                            | Return an array of `ScheduledTweet` |
| `POST /updateTweet`       | `{ "tweet": ScheduledTweet, "postAt": number }` | Change the text or time             |
| `DELETE /deleteScheduled` | `{ "tweet": ScheduledTweet }`                   | Remove a scheduled post             |

A `ScheduledTweet` looks like this:

```json
{
	"id": "6f1c2b8e-3d4a-4f7e-9a51-0c2d8e7b4a10",
	"content": ["First post of the thread", "Second post"],
	"postat": 1798884000000
}
```

`content` holds one string per post, and `postat` and `postAt` are Unix times in milliseconds.
NoteTweet treats any status outside 200 to 299 as a failure.

The scheduler posts with its own X credentials.
The **Post from** account in the composer only applies to posts you send right away, and the composer says so: **Scheduled posts use the scheduler's posting identity.**

## Turn on scheduling

1. Open **Settings → NoteTweet**.
2. Under **Scheduling**, turn on **Enable scheduling**.
3. Set **Scheduler URL** to the server's base URL, for example `https://scheduler.example.com`, with no trailing slash.
4. Set **Scheduler password** to the password your server expects.

The password goes in Obsidian Secret Storage, keyed to this vault.

## Schedule a post

1. Open the composer with **NoteTweet: Post tweet** and write your post or thread.
2. Select **Schedule**.
3. Pick a date and time. It starts at the next full hour and has to be in the future.
4. Select **Schedule** again.

A notice confirms the time, for example `Scheduled 'I moved my...' for 05-01-2027 09:00`.

Scheduled posts are text only. **Schedule** is disabled while any post has an image.

## Manage scheduled posts

Open **Settings → NoteTweet**, and next to **Scheduled tweets**, select **Open**.
The **Scheduled tweets** window lists each post with its time, and three buttons:

- **Edit** opens the post in the composer as **Edit scheduled post**. Select **Update** to save it.
- **Reschedule** asks for a new date and time.
- **Delete** asks for confirmation, then removes the post from the scheduler.
