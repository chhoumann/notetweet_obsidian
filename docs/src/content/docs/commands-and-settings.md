---
title: Commands and settings
slug: commands-and-settings
description: Every NoteTweet command and setting with its default, and how to preview a thread from the Obsidian CLI.
---

## Commands

Open the command palette and type "NoteTweet". You can also give each command a hotkey under **Settings → Hotkeys**.

<img src="/screenshots/command-palette.webp" alt="The command palette listing NoteTweet: Post tweet, Post file as thread, and Post selection as tweet." width="700" height="204" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/command-palette-dark.webp" alt="The command palette listing NoteTweet: Post tweet, Post file as thread, and Post selection as tweet." width="700" height="204" loading="lazy" decoding="async" class="shot light:sl-hidden">

| Command                     | What it does                                                                | Account         |
| --------------------------- | --------------------------------------------------------------------------- | --------------- |
| **Post tweet**              | Opens the composer, filled with any selected text                           | You choose      |
| **Post file as thread**     | Posts the marked thread in the open note                                    | Default account |
| **Post selection as tweet** | Posts the selected text as one post. Only listed while you're editing a note | Default account |

[Posting tweets and threads](/posting-tweets-and-threads/) covers each one in detail.

## Account settings

**Default account** is the account the two quick commands post from. **Add account** creates a new one, and each account then has its own section:

| Setting                         | What it does                                                         |
| ------------------------------- | -------------------------------------------------------------------- |
| **Account name**                | The name you see in **Post from**. It doesn't have to match your handle |
| **Connection**                  | **Test** asks X whether the credentials work                         |
| **API key**, **API secret**     | Identify your X app                                                  |
| **Access token**, **Access token secret** | Identify the X account to post from                        |
| **Remove account**              | Removes it from NoteTweet, after asking                              |

The four credentials are links to entries in Obsidian's Secret Storage. See [Using several X accounts](/accounts/) for setups with more than one.

## Posting and scheduling settings

<img src="/screenshots/settings-posting.webp" alt="The Posting and Scheduling groups in NoteTweet settings. Tweet tag is #tweeted, Auto-split tweets is on, and scheduling is turned on with an example server address." width="717" height="613" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/settings-posting-dark.webp" alt="The Posting and Scheduling groups in NoteTweet settings. Tweet tag is #tweeted, Auto-split tweets is on, and scheduling is turned on with an example server address." width="717" height="613" loading="lazy" decoding="async" class="shot light:sl-hidden">

| Setting                | Default | What it does                                                                                                    |
| ---------------------- | ------- | --------------------------------------------------------------------------------------------------------------- |
| **Tweet tag**          | Empty   | [Added after each post](/posting-tweets-and-threads/#tag-posted-notes) in your note once it's live               |
| **Auto-split tweets**  | On      | [Splits long text](/posting-tweets-and-threads/#how-auto-split-works) at 280 characters. Off allows up to 25,000 |
| **Enable scheduling**  | Off     | Adds **Schedule** to the composer and shows the next three settings                                             |
| **Scheduler URL**      | Empty   | The address of [your scheduler](/scheduling/)                                                                   |
| **Scheduler password** | Empty   | The password your scheduler expects                                                                             |
| **Scheduled tweets**   |         | **Open** lists what's waiting to go out                                                                         |

A **Migrate credentials** section appears at the top only if an [older version](/getting-started/#upgrading-from-an-older-notetweet) left credentials in the plugin's settings file.

## Preview from the Obsidian CLI

If you use the [Obsidian CLI](https://obsidian.md/help/cli), you can check a thread without opening the composer. This never posts or changes the note.

```sh
obsidian notetweet:preview path="Drafts/Launch.md" thread
```

You get the text and length of each post, and whether it fits:

```json
{
	"posts": [
		{
			"text": "The zine is out. Forty pages on keeping a reading notebook, printed on the good paper.",
			"weightedLength": 86,
			"valid": true
		}
	],
	"valid": true
}
```

- Leave out `path` to use the note that's open.
- Leave out `thread` to split the whole note at 280 characters instead of reading a marked thread.
- Image links count as text here, so a post with `![[photo.png]]` shows a higher number than it will on X.

If something's wrong, the output is an error, such as `{"error":"Thread is missing a THREAD END marker."}`.
