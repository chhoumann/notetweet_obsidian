---
title: Posting tweets and threads
slug: posting-tweets-and-threads
description: Write a thread in a note, check it in the composer, attach images, post it, and mark what you've used.
---

NoteTweet adds three commands to Obsidian.

| You want to                        | Run                         |
| ---------------------------------- | --------------------------- |
| Write or check something first     | **Post tweet**              |
| Send a finished thread from a note | **Post file as thread**     |
| Send the line you've selected      | **Post selection as tweet** |

:::caution[Two of these publish right away]
**Post file as thread** and **Post selection as tweet** don't ask first. They post from your default account as soon as you run them. When in doubt, use **Post tweet**.
:::

## Post a thread from a note

Write the thread in any note, between `THREAD START` and `THREAD END`. A line with `---` starts the next post.

```markdown wrap
THREAD START

I saved book highlights for ten years and never reread one. In March I moved them all into Obsidian.
![[bookshelf.png]]

---

One note per book. Each quote links to the chapter it came from.

---

Last week I needed a line about habits for a talk. I found it in ten seconds.

THREAD END
```

Select the whole thing, markers included, and run **Post tweet**. The composer opens with one card per post:

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-thread-phone.webp" width="366" height="724"><img src="/screenshots/composer-thread.webp" alt="The Compose post window with Post from set to Personal and three numbered cards. The first has a bookshelf image and buttons to attach, move, and delete." width="640" height="645" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-thread-phone-dark.webp" width="366" height="724"><img src="/screenshots/composer-thread-dark.webp" alt="The Compose post window with Post from set to Personal and three numbered cards. The first has a bookshelf image and buttons to attach, move, and delete." width="640" height="645" loading="lazy" decoding="async" class="shot modal"></picture>

Once you trust the result, you can skip the review and run **Post file as thread** instead.

Good to know:

- Give each marker and each `---` its own line, and write the markers in capitals.
- Only the text between the markers is posted. Keep notes to yourself anywhere else in the note.
- Only the first thread in a note is posted.
- Each post has to fit in 280 characters. NoteTweet won't split a post inside a marked thread.

## The composer

You can also open **Post tweet** with nothing selected and start from an empty card.

- Point at a card for its buttons: attach an image, move it, delete it. On mobile they're always visible.
- Press `Enter` three times in a row to split a card in two.
- Paste something long and NoteTweet [splits it into posts](/limits/#splitting-long-text).
- Choose the account in **Post from**.

When a post is too long, its card turns red, the counter goes below zero, and the **Post** button fades until you fix it.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-over-limit-phone.webp" width="364" height="439"><img src="/screenshots/composer-over-limit.webp" alt="A card outlined in red with minus 7 on its counter. Below it, the message A post is over 280 characters and a faded Post button." width="638" height="309" loading="lazy" decoding="async" class="shot"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/composer-over-limit-phone-dark.webp" width="364" height="439"><img src="/screenshots/composer-over-limit-dark.webp" alt="A card outlined in red with minus 7 on its counter. Below it, the message A post is over 280 characters and a faded Post button." width="638" height="309" loading="lazy" decoding="async" class="shot"></picture>

:::caution[The composer doesn't save drafts]
If you close it, the text in it is gone. Edits you make there don't change your note either, so write longer threads in a note.
:::

### Composer shortcuts

These use `Ctrl` on every system, including macOS.

| Keys                         | What it does                 |
| ---------------------------- | ---------------------------- |
| `Alt+Enter`                  | Add a post at the end        |
| `Ctrl+Enter`                 | Add a post below             |
| `Shift+Enter`                | Add a post above             |
| `Ctrl+↑` or `Ctrl+↓`         | Go to the previous or next post |
| `Ctrl+Shift+↑` or `Ctrl+Shift+↓` | Move the post up or down |
| `Ctrl+Shift+Delete`          | Delete the post              |

## Post a selection

Select a sentence in a note and run **Post selection as tweet**. It goes out as a single post.

If the selection is over 280 characters, nothing is posted. Use **Post tweet** to turn it into a thread.

## Images

Embed an image in the thread and it's attached to that post. The link itself doesn't show up on X.

```markdown wrap
Before and after.
![[before.png]] ![[after.png]]
```

In the composer, use the image button on a card, or paste an image. Typing `![[photo.png]]` there posts those characters instead.

You can attach up to four images to a post. [Limits and counting](/limits/#images) has the file sizes and formats.

## Before anything goes live

NoteTweet checks every post and uploads every image first. If something's wrong, nothing is posted.

X can still stop a thread halfway, for example when you've posted a lot in a short time. You'll see how far it got. Select **Great!** to close that window, and the composer has the rest ready:

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/continue-thread-phone.webp" width="366" height="472"><img src="/screenshots/continue-thread.webp" alt="The Continue thread window with the two posts that were not sent. Post from is locked to Personal." width="640" height="445" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/continue-thread-phone-dark.webp" width="366" height="472"><img src="/screenshots/continue-thread-dark.webp" alt="The Continue thread window with the two posts that were not sent. Post from is locked to Personal." width="640" height="445" loading="lazy" decoding="async" class="shot modal"></picture>

Select **Post** to pick up where the thread stopped. Don't run **Post file as thread** again, because that starts over from the first post.

## After posting

You get a link to each post and one chance to take them all down.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/posted-confirmation-phone.webp" width="366" height="286"><img src="/screenshots/posted-confirmation.webp" alt="The Your tweets are live! window with a link to each of the three posts and the buttons Delete and Great!" width="560" height="228" loading="lazy" decoding="async" class="shot modal"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/posted-confirmation-phone-dark.webp" width="366" height="286"><img src="/screenshots/posted-confirmation-dark.webp" alt="The Your tweets are live! window with a link to each of the three posts and the buttons Delete and Great!" width="560" height="228" loading="lazy" decoding="async" class="shot modal"></picture>

After you close this window, delete posts on X.

## Tag posted notes

In settings, set **Tweet tag** to something like `#tweeted`. After you close the window above, NoteTweet adds the tag after each post in your note.

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/tweet-tag-note-phone.webp" width="358" height="204"><img src="/screenshots/tweet-tag-note.webp" alt="The second and third post in the note, each followed by a blue #tweeted tag." width="588" height="204" loading="lazy" decoding="async" class="shot"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/tweet-tag-note-phone-dark.webp" width="358" height="204"><img src="/screenshots/tweet-tag-note-dark.webp" alt="The second and third post in the note, each followed by a blue #tweeted tag." width="588" height="204" loading="lazy" decoding="async" class="shot"></picture>

NoteTweet looks for the exact text that went live, in the note you have open. It can miss a post that you edited in the composer, that was split, or that has a link or an image.

Remove the tag before you post the same text again, or it's posted too.
