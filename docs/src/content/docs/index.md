---
title: NoteTweet
description: Post tweets and threads to X from your Obsidian notes, with a thread composer, X-accurate character counts, image attachments, and credentials kept in Obsidian Secret Storage.
sidebar:
  label: Overview
---

NoteTweet is an Obsidian plugin for posting to X (formerly Twitter).
You write in your vault, and NoteTweet sends the text to X through your own X developer app.

<img src="/screenshots/composer-thread.webp" alt="The NoteTweet composer with a three-post thread about reading notes. The first post has a bookshelf photo attached, and the third shows 18 characters left." width="688" height="760" loading="lazy" decoding="async" class="screenshot narrow dark:sl-hidden">
<img src="/screenshots/composer-thread-dark.webp" alt="The NoteTweet composer with a three-post thread about reading notes. The first post has a bookshelf photo attached, and the third shows 18 characters left." width="688" height="760" loading="lazy" decoding="async" class="screenshot narrow light:sl-hidden">

## What you can do

- Open the composer with **Post tweet** to write a single post or a thread, one card per post.
- Post the text you have selected with **Post selection as tweet**.
- Mark a thread in a note with `THREAD START` and `THREAD END`, then post it with **Post file as thread**.
- Attach up to four images per post, from your vault or by pasting.
- Let NoteTweet split long text into a thread at 280 characters, counted the way X counts them.
- Delete what you just posted from the confirmation window.
- Add a tag such as `#tweeted` to the note after a post goes live.
- Post from more than one X account.

## Before you start

NoteTweet needs Obsidian 1.13.4 or later.
It signs every request with your own X app's OAuth 1.0a keys, and X has disabled OAuth 1.0a for newly created apps.
Read [Getting started](/getting-started/) before you install, so you know which X app you can use.

## Next steps

- [Getting started](/getting-started/): install NoteTweet, connect your X account, and post your first tweet.
- [Posting tweets and threads](/posting-tweets-and-threads/): the composer, thread syntax, splitting, images, and tags.
- [Scheduling](/scheduling/): post later through a scheduler you host yourself.
- [Commands and settings](/commands-and-settings/): every command and setting with its default.
- [Troubleshooting](/troubleshooting/): connection errors, failed posts, and image problems.
