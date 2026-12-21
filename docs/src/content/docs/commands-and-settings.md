---
title: Commands and settings
slug: commands-and-settings
description: Every NoteTweet command, setting, and default, plus the notetweet:preview handler for the Obsidian CLI.
---

## Commands

Run these from the command palette. Each one shows up as **NoteTweet: ...**.

| Command                     | What it does                                                                   | Account                 |
| --------------------------- | ------------------------------------------------------------------------------ | ----------------------- |
| **Post tweet**              | Opens the composer. Selected text, if any, fills it.                           | Chosen in **Post from** |
| **Post selection as tweet** | Posts the selected text as one tweet, right away. Only available in an editor. | Default account         |
| **Post file as thread**     | Posts the first `THREAD START` / `THREAD END` block in the active note.        | Default account         |

See [Posting tweets and threads](/posting-tweets-and-threads/) for how each one handles text and images.

## Settings

Open **Settings → NoteTweet**.

### X accounts

| Setting             | Default                   | What it does                                                                                       |
| ------------------- | ------------------------- | -------------------------------------------------------------------------------------------------- |
| **Default account** | The first account you add | Used by **Post selection as tweet** and **Post file as thread**. Appears once you have an account. |
| **Add account**     |                           | Adds a group named "Account 1", "Account 2", and so on.                                            |

If this device has no Secret Storage, the group shows **Secret storage unavailable** instead of the credential fields.
Check Obsidian's keychain settings, then reload NoteTweet.

### Each account

Every account gets its own group, headed by its name.

| Setting                 | What it does                                                                       |
| ----------------------- | ---------------------------------------------------------------------------------- |
| **Account name**        | The name shown in **Post from** and **Default account**.                           |
| **Connection**          | Shows **Not checked.** until you select **Test**, which checks the account with X. |
| **API key**             | Links the secret holding your app's API Key.                                       |
| **API secret**          | Links the secret holding your app's API Key Secret.                                |
| **Access token**        | Links the secret holding your Access Token.                                        |
| **Access token secret** | Links the secret holding your Access Token Secret.                                 |
| **Remove account**      | Removes the account after you confirm.                                             |

The four credential fields pick a secret from Obsidian Secret Storage, by name.
You can link the same secret to more than one account.

When you remove an account, NoteTweet clears only the secrets it created for that account and that no other account links.
Secrets you added and linked yourself stay in Secret Storage.

### Posting

| Setting               | Default     | What it does                                                                                                              |
| --------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------- |
| **Tweet tag**         | Empty (off) | Text added after a post's text in the active note once it goes live, for example `#tweeted`.                              |
| **Auto-split tweets** | On          | Splits long text into a thread at 280 characters. Turn it off to post up to 25,000 characters, which needs a paid X plan. |

### Scheduling

| Setting                | Default | What it does                                                     |
| ---------------------- | ------- | ---------------------------------------------------------------- |
| **Enable scheduling**  | Off     | Adds a **Schedule** button to the composer.                      |
| **Scheduler URL**      | Empty   | Base URL of your scheduler server.                               |
| **Scheduler password** | Empty   | Password your scheduler expects. Stored in Secret Storage.       |
| **Scheduled tweets**   |         | **Open** lists, edits, reschedules, and deletes scheduled posts. |

The last three appear once scheduling is on. See [Scheduling](/scheduling/).

### Migrate credentials

This group only appears while older credentials are still in the plugin's `data.json`.
**Migrate now** moves them into Secret Storage. For Secure Mode credentials, it asks for your old password first.

## Preview from the Obsidian CLI

NoteTweet adds a `notetweet:preview` handler to the [Obsidian CLI](https://obsidian.md/help/cli).
It reads a note, splits or checks it the way NoteTweet would, and prints JSON. It never posts, edits the note, or makes network requests.

```sh
obsidian notetweet:preview path="Drafts/Launch.md"
obsidian notetweet:preview path="Drafts/Launch.md" thread
```

- `path` is a Markdown note's path in the vault. Leave it out to use the active note.
- Without `thread`, NoteTweet auto-splits the whole note at 280 characters.
- With `thread`, it reads the first marked thread and keeps each post as written, even when one is too long.

The output lists each post with its text, X-weighted length, and whether it's valid:

```json
{
	"posts": [
		{
			"text": "I moved my reading notes into Obsidian last month. A thread on what changed.",
			"weightedLength": 76,
			"valid": true
		},
		{
			"text": "Highlights land in one folder now, and each book gets one note.",
			"weightedLength": 63,
			"valid": true
		}
	],
	"valid": true
}
```

A post is valid when it has text and is 280 weighted characters or fewer.
When the note can't be read as a thread, or the path isn't a Markdown note in the vault, the output has an `error` field instead, for example `{"error":"Thread is missing a THREAD END marker."}`.
