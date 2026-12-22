---
title: Posting tweets and threads
slug: posting-tweets-and-threads
description: Write in the composer or mark a thread in a note, attach images, see how characters are counted and long text is split, and tag what you've posted.
---

NoteTweet adds three commands. Which one you want depends on whether you'd like to look things over before they go live.

| Run this                    | When                                       | What happens                                  |
| --------------------------- | ------------------------------------------ | --------------------------------------------- |
| **Post tweet**              | You want to write or review first          | Opens the composer, filled with any selection |
| **Post file as thread**     | The note holds a finished, marked thread   | Posts the thread right away                   |
| **Post selection as tweet** | You selected a line that's ready to go out | Posts the selection right away, as one post   |

The last two publish without asking, from your default account.

## The composer

Run **NoteTweet: Post tweet**. Each post in the thread is a card.

<img src="/screenshots/composer-thread.webp" alt="The Compose post window with Post from set to Personal and three numbered cards. The first has a bookshelf image and buttons to attach, move, and delete. The third shows 24 characters left." width="640" height="710" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/composer-thread-dark.webp" alt="The Compose post window with Post from set to Personal and three numbered cards. The first has a bookshelf image and buttons to attach, move, and delete. The third shows 24 characters left." width="640" height="710" loading="lazy" decoding="async" class="shot light:sl-hidden">

- Hover over a card, or click into it, for buttons that attach an image, move the post, or delete it. On mobile they're always visible.
- **Add post** puts a new card at the end. Pressing `Enter` three times in a row splits a card in two.
- A countdown appears on a card when 30 or fewer characters are left.

If you have text selected in a note, the composer starts with it. A selection from `THREAD START` to `THREAD END` becomes one card per post, and other long text is [split for you](#how-auto-split-works).
Select both markers. With only one of them, NoteTweet treats everything as plain text, marker included.

:::caution
The composer doesn't save drafts. If you close it, the text in it is gone. Edits you make there aren't written back to the note either, so keep longer threads in a note.
:::

**Post** turns grey while a post is empty or too long, and the bottom of the window tells you why.

<img src="/screenshots/composer-over-limit.webp" alt="The third card outlined in red with minus 7 on its counter, the message A post is over 280 characters, and a greyed out Post button." width="640" height="736" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/composer-over-limit-dark.webp" alt="The third card outlined in red with minus 7 on its counter, the message A post is over 280 characters, and a greyed out Post button." width="640" height="736" loading="lazy" decoding="async" class="shot light:sl-hidden">

### Composer shortcuts

These use `Ctrl` on every system, including macOS.

| Keys                                          | Action                                           |
| --------------------------------------------- | ------------------------------------------------ |
| `Alt+Enter`                                   | Add a post at the end                            |
| `Shift+Enter`                                 | Add a post above this one                        |
| `Ctrl+Enter`                                  | Add a post below this one                        |
| `Ctrl+ArrowUp` / `Ctrl+ArrowDown`             | Go to the post above or below                    |
| `Ctrl+Shift+ArrowUp` / `Ctrl+Shift+ArrowDown` | Move this post up or down                        |
| `Ctrl+Shift+Delete`                           | Delete this post                                 |
| `Backspace` in an empty post                  | Delete this post                                 |

Plain `Enter` starts a new line. Once a post has reached 280 characters, `Enter` adds a new post at the end instead.

## Post a thread from a note

Write the thread anywhere in a note, between two markers. A line with `---` starts the next post.

```markdown wrap
THREAD START

I saved book highlights for ten years and never reread them. In March I moved them all into Obsidian. Here's what changed.
![[bookshelf.png]]

---

One note per book. Highlights go in as I read, and each one links to the chapter it came from.

---

The surprise was search. Last week I needed a line about habit loops for a talk and found it in ten seconds.

THREAD END
```

In Obsidian's editor, the `---` lines show up as dividers:

<img src="/screenshots/thread-note.webp" alt="A note in Obsidian. Between THREAD START and THREAD END are three posts, the first with a bookshelf image, separated by lines." width="900" height="810" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/thread-note-dark.webp" alt="A note in Obsidian. Between THREAD START and THREAD END are three posts, the first with a bookshelf image, separated by lines." width="900" height="810" loading="lazy" decoding="async" class="shot light:sl-hidden">

Run **NoteTweet: Post file as thread** to publish it from your default account. To review it first, select it and run **Post tweet**.

A few rules apply:

- `THREAD START`, `THREAD END`, and `---` each need a line to themselves, in capitals.
- Text outside the markers is never posted, so you can keep notes to yourself above and below.
- NoteTweet posts one thread per note: the first `THREAD START` to the first `THREAD END`.
- Every post must fit in 280 characters. NoteTweet won't split a post you've marked yourself.
- Blank lines inside a post are kept. Blank lines next to a marker or `---` are dropped.
- Inside a code block, markers and `---` count as ordinary text.

## Post a selection

Select some text and run **NoteTweet: Post selection as tweet**. It's published as one post from your default account.

A selection over 280 characters isn't split. NoteTweet stops with `Post 1 is over 280 characters.` Run **Post tweet** instead to turn it into a thread.

## Images

Embed an image in your thread or selection and it's attached to that post. The link itself is removed from the text.

```markdown wrap
Before and after.
![[before.png]] ![[after.png]]
```

`[[photo.png]]` works the same way as `![[photo.png]]`. Links to other notes, like `[[Project notes]]`, stay in the text as they are.

In the composer you can also:

- Select the image button on a card and pick an image from your vault.
- Paste an image. NoteTweet saves it to your attachment folder and attaches it.

Typing `![[photo.png]]` into a card doesn't attach anything. It posts those characters.

| Limit                | Value                                                                                    |
| -------------------- | ---------------------------------------------------------------------------------------- |
| Images per post      | 4                                                                                        |
| Animated GIFs        | X accepts one per post, with no other images                                             |
| File size            | [X's limits](https://docs.x.com/x-api/media/introduction): 5 MB, or 15 MB for a GIF     |
| Formats              | JPG, PNG, GIF, and WebP. NoteTweet also sends BMP and TIFF, which X doesn't list         |

Captions such as `![[photo.png|My desk]]` aren't sent as alt text. Add alt text on X if you need it.
If a long selection is split into several posts, all of its images go on the first one.

## Before anything goes live

NoteTweet checks every post and uploads every image before it sends the first post. If one post is too long or an image is missing, nothing is published.

X can still stop a thread halfway, for example when you hit a rate limit. NoteTweet then shows how far it got, such as `Posted 1 of 3, the rest failed`, and lists the posts that are live. Close that window with **Great!** and the composer has the rest ready:

<img src="/screenshots/continue-thread.webp" alt="The Continue thread window with the two posts that were not sent. Post from is locked to Personal." width="640" height="510" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/continue-thread-dark.webp" alt="The Continue thread window with the two posts that were not sent. Post from is locked to Personal." width="640" height="510" loading="lazy" decoding="async" class="shot light:sl-hidden">

Fix the problem and select **Post** to carry on where the thread stopped.
Don't run **Post file as thread** again, because that starts a second thread from the first post.

If you'd rather start over, select **Delete** instead of **Great!** to take down the posts that went out.

## After posting

You get a link to each post, and a last chance to take them all down.

<img src="/screenshots/posted-confirmation.webp" alt="The Your tweets are live! window with a link to each of three posts and the buttons Delete and Great!" width="560" height="247" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/posted-confirmation-dark.webp" alt="The Your tweets are live! window with a link to each of three posts and the buttons Delete and Great!" width="560" height="247" loading="lazy" decoding="async" class="shot light:sl-hidden">

**Delete** asks once more, then removes every post in the list from X. After you close this window, delete posts on X itself.

## Tag posted notes

Set **Tweet tag** in settings to something like `#tweeted`. After you close the confirmation window, NoteTweet adds the tag after each post's text in the note.

<img src="/screenshots/tweet-tag-note.webp" alt="A note after posting. A blue #tweeted tag follows each of the three posts." width="900" height="610" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/tweet-tag-note-dark.webp" alt="A note after posting. A blue #tweeted tag follows each of the three posts." width="900" height="610" loading="lazy" decoding="async" class="shot light:sl-hidden">

NoteTweet looks for the exact text X sends back, in whichever note is open at that moment. A post can miss its tag when:

- you edited the text in the composer, or NoteTweet split it
- it contains a link, which X returns in shortened form
- it has an image, if X adds a link for it to the text
- you switched to another note before closing the window

The tag becomes part of the note. Remove it before you post the same text again, or it's posted too.

## Character counting

NoteTweet uses [X's counting rules](https://docs.x.com/fundamentals/counting-characters), so a post that fits here fits on X.

| Text                                   | Counts as |
| -------------------------------------- | --------- |
| Most letters, digits, and punctuation  | 1         |
| Emoji, however complex                 | 2         |
| Chinese, Japanese, or Korean character | 2         |
| Any link, including bare `obsidian.md` | 23        |

## How auto-split works

With **Auto-split tweets** on, NoteTweet turns text over 280 characters into several posts when you open the composer with a long selection, or paste long text into it.

It breaks after a sentence when it can, and otherwise between words. It never cuts through a link or an emoji.
Text you type isn't split as you go. The card turns red, and you decide where to break it.

If your X account has a paid plan with longer posts, turn **Auto-split tweets** off. The limit becomes 25,000 characters, and nothing is split.
