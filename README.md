<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/readme/hero-light.svg">
    <img src="docs/readme/hero-light.svg" width="100%" alt="NoteTweet for Obsidian. Write it in a note. Post it as a thread.">
  </picture>
</h1>

NoteTweet is an [Obsidian](https://obsidian.md) plugin for posting to X (formerly Twitter). Draft a thread in any note, check it in the composer, and publish it from your own account.

**[Read the docs and try the live demo at notetweet.obsidian.guide](https://notetweet.obsidian.guide)**

[Quickstart](#quickstart) · [Write a thread](#write-a-thread) · [What it does](#what-it-does) · [Help](#help)

> [!IMPORTANT]
> NoteTweet works only with an X developer app you **already have**. New X apps can't connect.
>
> It signs in with OAuth 1.0a, which X has [switched off for new apps](https://docs.x.com/fundamentals/developer-apps) and plans to retire for every app on March 31, 2027. If your app shows an API Key and an Access Token, you're set.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/screenshots/composer-thread-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="docs/public/screenshots/composer-thread.webp">
    <img src="docs/public/screenshots/composer-thread.webp" width="560" alt="The NoteTweet composer in Obsidian with one card for each of three posts. The first has a bookshelf image attached.">
  </picture>
</p>

## Quickstart

You need Obsidian 1.13.4 or later, on desktop or mobile.

1. In Obsidian, go to **Settings → Community plugins → Browse**, search for **NoteTweet**, then install and enable it.
2. In the [X developer console](https://console.x.com), set your app to **Read and write**. Then copy its API Key, API Key Secret, Access Token, and Access Token Secret.
3. In **Settings → NoteTweet**, select **Add account**, link the four values, and select **Test**. It should say **Connected to X.**
4. Run **NoteTweet: Post tweet** from the command palette.

If you change the app's permissions later, regenerate the Access Token, because it keeps the ones it was created with. X [charges for each post](https://docs.x.com/x-api/getting-started/pricing) made through its API. The plugin is free.

[Getting started](https://notetweet.obsidian.guide/getting-started/) walks through every step.

## Write a thread

Put this anywhere in a note. Each `---` starts the next post.

```markdown
THREAD START

I saved book highlights for ten years and never reread one. In March I moved them all into Obsidian.
![[bookshelf.png]]

---

One note per book. Each quote links to the chapter it came from.

THREAD END
```

Run **NoteTweet: Post file as thread** to publish it right away. To review it first, select it and run **NoteTweet: Post tweet**.

## What it does

- **Counts like X does.** Links are 23 characters and emoji are 2, so what fits here fits there.
- **Splits long text** into posts at the end of a sentence.
- **Attaches images** embedded in the note, up to four per post.
- **Checks first.** Every post is checked and every image uploaded before anything goes live. If X stops a thread partway, you can continue it from where it stopped.
- **Undoes mistakes.** The window that confirms your posts has a **Delete** button.
- **Marks what you've posted** with a tag of your choice, such as `#tweeted`.
- **Handles several X accounts.** Pick one for each post.
- **Keeps your keys on your device,** in Obsidian's Secret Storage.
- **Schedules posts,** if you [run a scheduler server](https://notetweet.obsidian.guide/scheduling/).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/public/screenshots/tweet-tag-note-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="docs/public/screenshots/tweet-tag-note.webp">
    <img src="docs/public/screenshots/tweet-tag-note.webp" width="560" alt="Two posts in a note after posting, each followed by a blue #tweeted tag.">
  </picture>
</p>

## Help

- [Troubleshooting](https://notetweet.obsidian.guide/troubleshooting/) lists what each message means.
- [Commands and settings](https://notetweet.obsidian.guide/commands-and-settings/) covers every option, including how to preview a thread from the Obsidian CLI.
- Found a bug or missing something? [Open an issue](https://github.com/chhoumann/notetweet_obsidian/issues).

## Development

```sh
pnpm install
pnpm run dev    # rebuild main.js as you edit
pnpm run test
```

[AGENTS.md](AGENTS.md) covers linting, formatting, and testing in a live Obsidian.

The docs site in `docs/` is a separate Astro project with its own lockfile. Run `pnpm install` and `pnpm run dev` in that folder. Its landing page imports the plugin's parser from `src/`, so changes to thread syntax show up there too. The theme in `docs/src/obsidian-guide-theme/` is a synced copy, so don't edit it here.

## License

[MIT](LICENSE)
