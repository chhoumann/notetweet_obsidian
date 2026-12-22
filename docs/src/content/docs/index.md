---
title: NoteTweet
description: An Obsidian plugin that posts tweets and threads to X from your notes, with a thread composer, X's own character counting, images, and support for several accounts.
sidebar:
  label: Home
---

NoteTweet is an Obsidian plugin for posting to X (formerly Twitter).
You draft in your vault, and NoteTweet publishes the text to X through your own X developer app.

Before you install, check that you have an X developer app with OAuth 1.0a already turned on.
X has disabled it for newly created apps and plans to retire it on March 31, 2027. [Getting started](/getting-started/#check-your-x-app-first) explains what to look for.

## Turn a note into a thread

Mark the thread in any note. Each `---` line starts the next post.

```markdown wrap
THREAD START

I saved book highlights for ten years and never reread one. In March I moved them all into Obsidian.
![[bookshelf.png]]

---

One note per book. Each quote links to the chapter it came from.

THREAD END
```

Then run **NoteTweet: Post file as thread**, or select the thread and run **NoteTweet: Post tweet** to look it over first.

## What else it does

- The composer shows one card per post, where you can edit, reorder, and attach images.
- Characters are counted the way X counts them. A link is always 23, and an emoji is 2.
- Long text is split into posts at the end of a sentence.
- Every post is checked and every image uploaded before the first post goes out.
- If X stops a thread partway, you can continue it from the first unsent post.
- A tag such as `#tweeted` can mark what you've posted in the note.
- You can add several X accounts and pick one for each post.
- Your X credentials stay in Obsidian's Secret Storage on your device.

## Guides

- [Getting started](/getting-started/): install NoteTweet, connect your X app, and send a first post.
- [Posting tweets and threads](/posting-tweets-and-threads/): the composer, thread syntax, images, and tags.
- [Using several X accounts](/accounts/): name them, set a default, and switch per post.
- [Scheduling](/scheduling/): post later through a server you run.
- [Limits and counting](/limits/): character counts, splitting, and image sizes.
- [Commands and settings](/commands-and-settings/): every command and option with its default.
- [Troubleshooting](/troubleshooting/): what each message means and how to fix it.
