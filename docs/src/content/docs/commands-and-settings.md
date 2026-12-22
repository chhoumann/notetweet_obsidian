---
title: Commands and settings
slug: commands-and-settings
description: Every NoteTweet command and setting with its default, and how to preview a thread from the Obsidian CLI.
---

## Commands

Open the command palette and type "NoteTweet". You can also give each command a hotkey under **Settings → Hotkeys**.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/command-palette-phone.webp" width="312" height="204"><img src="/screenshots/command-palette.webp" alt="The command palette listing NoteTweet: Post tweet, Post file as thread, and Post selection as tweet." width="700" height="204" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/command-palette-phone-dark.webp" width="312" height="204"><img src="/screenshots/command-palette-dark.webp" alt="The command palette listing NoteTweet: Post tweet, Post file as thread, and Post selection as tweet." width="700" height="204" loading="lazy" decoding="async" class="shot modal"></picture>

| Command                     | What it does                                                    |
| --------------------------- | --------------------------------------------------------------- |
| **Post tweet**              | Opens the composer, filled with any selected text               |
| **Post file as thread**     | Posts the marked thread in the open note, right away            |
| **Post selection as tweet** | Posts the selected text, right away. Shows up while you're editing a note |

The last two post from your default account. [Posting tweets and threads](/posting-tweets-and-threads/) covers each one.

## Account settings

**Default account** is the one the last two commands post from. **Add account** creates another, and each account has its own section:

| Setting            | What it does                                                     |
| ------------------ | ---------------------------------------------------------------- |
| **Account name**   | What you see in **Post from**. It doesn't have to match your handle |
| **Connection**     | **Test** asks X whether the credentials work                     |
| **API key** and **API secret** | Identify your X app                                  |
| **Access token** and **Access token secret** | Identify the X account to post from    |
| **Remove account** | Removes it from NoteTweet, after asking                          |

The credentials are links to entries in Obsidian's Secret Storage. See [Getting started](/getting-started/#add-your-account-in-notetweet) to fill them in.

## Posting settings

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/settings-posting-phone.webp" width="340" height="320"><img src="/screenshots/settings-posting.webp" alt="The Posting group in NoteTweet settings. Tweet tag is set to #tweeted and Auto-split tweets is on." width="705" height="247" loading="lazy" decoding="async" class="shot"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/settings-posting-phone-dark.webp" width="340" height="320"><img src="/screenshots/settings-posting-dark.webp" alt="The Posting group in NoteTweet settings. Tweet tag is set to #tweeted and Auto-split tweets is on." width="705" height="247" loading="lazy" decoding="async" class="shot"></picture>

- **Tweet tag** is [added after each post](/posting-tweets-and-threads/#tag-posted-notes) in your note once it's live. It's empty at first, which turns it off.
- **Auto-split tweets** [splits long text](/limits/#splitting-long-text) at 280 characters. It's on by default. Turn it off for [longer posts](/limits/#longer-posts).

## Scheduling settings

**Enable scheduling** is off by default. Turning it on adds a **Schedule** button to the composer and shows three more settings:

- **Scheduler URL** is the address of [your scheduler](/scheduling/).
- **Scheduler password** is the password it expects.
- **Scheduled tweets** lists what's waiting to go out.

A **Migrate credentials** section appears at the top only if an [older version](/getting-started/#upgrading-from-an-older-notetweet) left credentials in the plugin's settings file.

## Preview from the Obsidian CLI

If you use the [Obsidian CLI](https://obsidian.md/help/cli), you can check a thread without opening the composer. This never posts or changes the note.

```sh
obsidian notetweet:preview path="Drafts/Reading notes.md" thread
```

You get the text and length of each post, and whether it fits:

```json
{
	"posts": [
		{
			"text": "One note per book. Each quote links to the chapter it came from.",
			"weightedLength": 64,
			"valid": true
		}
	],
	"valid": true
}
```

- Leave out `path` to use the note that's open.
- Leave out `thread` to split the whole note at 280 characters instead of reading a marked thread.
- Image links count as text here, so a post with `![[photo.png]]` shows a higher number than it will on X.

If something's wrong, you get an error instead:

```json
{ "error": "Thread is missing a THREAD END marker." }
```
