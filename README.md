# NoteTweet for Obsidian

Post tweets and threads to X (formerly Twitter) from your Obsidian notes.

[![Release](https://img.shields.io/github/v/release/chhoumann/notetweet_obsidian?style=for-the-badge)](https://github.com/chhoumann/notetweet_obsidian/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/chhoumann/notetweet_obsidian/total.svg?style=for-the-badge)](https://github.com/chhoumann/notetweet_obsidian/releases)

Full documentation: **[notetweet.obsidian.guide](https://notetweet.obsidian.guide)**

![The NoteTweet composer with a three-post thread, a bookshelf photo attached to the first post, and the Post from account picker.](docs/public/screenshots/composer-thread.webp)

## What it does

- **Post tweet** opens a composer with one card per post. Selected text fills it, and a long selection becomes a thread.
- **Post selection as tweet** posts the selected text right away.
- **Post file as thread** posts the first `THREAD START` / `THREAD END` block in the active note.
- Long text splits into a thread at 280 characters, counted the way X counts them (links are 23, emoji and CJK characters are 2).
- Each post can carry up to four images, picked from your vault, pasted, or linked in the note as `![[photo.png]]`.
- The confirmation window links to each post and can delete them again.
- An optional tag, such as `#tweeted`, goes after each post's text in the note.
- Named X accounts, with a default for the quick-post commands.
- Credentials live in Obsidian Secret Storage, never in `data.json`.
- Optional scheduling through a scheduler server you host.

## Requirements

- Obsidian 1.13.4 or later, on desktop or mobile.
- An X developer app with OAuth 1.0a enabled and **Read and write** permissions.

X has disabled OAuth 1.0a for newly created apps and plans to retire it on March 31, 2027 ([X developer docs](https://docs.x.com/fundamentals/developer-apps)).
NoteTweet signs its requests with OAuth 1.0a, so it only works with an existing app that already has it enabled.

## Get started

1. Install NoteTweet from **Settings → Community plugins → Browse**, then enable it.
2. In your app in the [X developer console](https://console.x.com), copy the API Key, API Key Secret, Access Token, and Access Token Secret. If you changed the app to Read and write after generating the Access Token, regenerate it.
3. In **Settings → NoteTweet**, select **Add account**.
4. Select **Link...** beside **API key**, **API secret**, **Access token**, and **Access token secret**, and link a secret holding each value.
5. Select **Test**. It should read **Connected to X.**
6. Run **NoteTweet: Post tweet**, write something, and select **Post**.

Secret Storage stays on the device, so link the four secrets again on each device you post from.
Older versions kept credentials in `data.json`. NoteTweet moves them into Secret Storage when it loads. For Secure Mode credentials, select **Migrate now** in settings and enter your old password.

See [Getting started](https://notetweet.obsidian.guide/getting-started/) for the full walkthrough.

## Threads in a note

```markdown
THREAD START

I moved my reading notes into Obsidian last month. A thread on what changed.

---

Highlights land in one folder now, and each book gets one note.

THREAD END
```

Put `THREAD START`, `THREAD END`, and each `---` separator on a line of their own.
NoteTweet checks every post and uploads every image before it sends the first one.
If X rejects a post partway through, the composer opens with the rest so you can continue the thread.

See [Posting tweets and threads](https://notetweet.obsidian.guide/posting-tweets-and-threads/) for the composer shortcuts, splitting rules, images, and tags.

## Preview from the Obsidian CLI

```sh
obsidian notetweet:preview path="Drafts/Launch.md"
obsidian notetweet:preview path="Drafts/Launch.md" thread
```

Prints each post's text, X-weighted length, and validity as JSON. It never posts or edits the note.

## More

- [Commands and settings](https://notetweet.obsidian.guide/commands-and-settings/)
- [Scheduling](https://notetweet.obsidian.guide/scheduling/)
- [Troubleshooting](https://notetweet.obsidian.guide/troubleshooting/)

Found a bug or want a feature? [Open an issue](https://github.com/chhoumann/notetweet_obsidian/issues).

## Docs site

The docs in `docs/` are a separate Astro and Starlight project with their own lockfile.
Run `pnpm install` and `pnpm run dev` inside `docs/` to work on them.
The theme in `docs/src/obsidian-guide-theme/` is synced from the shared obsidian.guide theme kit, so change it there rather than here.
