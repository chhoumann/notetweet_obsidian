---
title: Posting tweets and threads
slug: posting-tweets-and-threads
description: Write posts in the NoteTweet composer, mark threads in notes with THREAD START and THREAD END, attach images, and see how NoteTweet counts and splits text.
---

NoteTweet has three ways to post.
The composer lets you review and edit before anything goes to X.
The two quick-post commands send straight away through your default account.

## The composer

Run **NoteTweet: Post tweet** to open the **Compose post** window.

Each post in a thread gets its own card. A numbered rail connects the cards once there are two or more.
Hover a card to attach an image, move the post up or down, or delete it.
Select **Add post** below the last card to add one at the end.

<img src="/screenshots/composer-thread.webp" alt="The Compose post window with Post from set to @readingnotes and three numbered cards. Card 1 has a bookshelf photo and its attach, move, and delete buttons showing. Card 3 shows 18 characters left." width="688" height="760" loading="lazy" decoding="async" class="screenshot narrow dark:sl-hidden">
<img src="/screenshots/composer-thread-dark.webp" alt="The Compose post window with Post from set to @readingnotes and three numbered cards. Card 1 has a bookshelf photo and its attach, move, and delete buttons showing. Card 3 shows 18 characters left." width="688" height="760" loading="lazy" decoding="async" class="screenshot narrow light:sl-hidden">

**Post from** picks the X account for this post. It starts on your default account.

If you have text selected in a note when you open the composer, it starts with that text:

- A `THREAD START` / `THREAD END` block becomes one card per post, split at each `---` line.
- Any other text over 280 characters is split into a thread for you, unless **Auto-split tweets** is off.
- Image links such as `![[cover.png]]` become attachments. See [Images](#images).

Paste text that takes a post over 280 characters and NoteTweet splits it into new cards.

**Post** stays disabled while any card is empty or over 280 characters. The footer says which, for example **A post is over 280 characters**.

### Composer shortcuts

| Keys                                                    | Action                        |
| ------------------------------------------------------- | ----------------------------- |
| `Alt+Enter`                                             | Add a new post at the end     |
| `Enter` with the post at 280 characters (auto-split on) | Add a new post at the end     |
| Three line breaks in a row                              | Split the post at that point  |
| `Shift+Enter`                                           | Insert a post above           |
| `Ctrl+Enter`                                            | Insert a post below           |
| `Ctrl+ArrowUp` / `Ctrl+ArrowDown`                       | Focus the post above or below |
| `Ctrl+Shift+ArrowUp` / `Ctrl+Shift+ArrowDown`           | Move the post up or down      |
| `Ctrl+Shift+Delete`                                     | Delete the post               |
| `Backspace` in an empty post                            | Delete the post               |

The shortcuts use `Ctrl` on macOS too.
NoteTweet won't add a new post while another one is still empty.

## Post a selection

Select text in a note and run **NoteTweet: Post selection as tweet**.
NoteTweet posts it as one tweet through your default account, with no composer.

The selection is never split. With **Auto-split tweets** on, a selection over 280 characters stops with `Post 1 is over 280 characters.`
To post a long selection as a thread, open the composer with the text selected instead.

## Post a thread from a note

Mark the thread in your note, then run **NoteTweet: Post file as thread**.

```markdown
THREAD START

I moved my reading notes into Obsidian last month. A thread on what changed.

---

Highlights land in one folder now, and each book gets one note.

---

The best part is search. I find quotes in seconds instead of flipping through apps.

THREAD END
```

Here is a longer thread in Obsidian, with an image on the first post:

<img src="/screenshots/thread-note.webp" alt="A note in Obsidian with a thread between THREAD START and THREAD END. Three posts are separated by --- lines, and the first post embeds bookshelf.jpg at 320 pixels wide." width="900" height="610" loading="lazy" decoding="async" class="screenshot dark:sl-hidden">
<img src="/screenshots/thread-note-dark.webp" alt="A note in Obsidian with a thread between THREAD START and THREAD END. Three posts are separated by --- lines, and the first post embeds bookshelf.jpg at 320 pixels wide." width="900" height="610" loading="lazy" decoding="async" class="screenshot light:sl-hidden">

The rules:

- `THREAD START`, `THREAD END`, and `---` each go on a line by themselves. Up to three leading spaces and any trailing spaces or tabs are fine.
- NoteTweet uses the first `THREAD START` and the first `THREAD END` in the note. Text outside them isn't posted.
- Blank lines right next to a marker or a `---` are dropped. Blank lines inside a post are kept.
- Lines inside fenced code blocks (` ``` ` or `~~~`) are post text, even when they look like markers.
- Every post needs text or an image, and each must fit in 280 characters (25,000 with **Auto-split tweets** off). Posts from a marked thread are never re-split.

NoteTweet stops before posting when the structure is wrong, for example `Could not parse a thread in Launch.md: Thread is missing a THREAD END marker.`

This command posts through your default account without opening the composer.

## Before anything goes live

NoteTweet checks every post and uploads every image before it sends the first post.
A missing image or an over-long post stops the whole thread, and nothing reaches X.

If X rejects a post partway through a thread, NoteTweet shows which ones went out, for example `Posted 2 of 5, the rest failed: ...`.

- From the composer, the window stays open as **Continue thread**, holding the posts that didn't go out. Fix the problem and select **Post** to reply to the last live post.
- From **Post file as thread**, close the confirmation window and the composer opens with the unsent posts, ready to continue the thread.
- If you select **Delete** in the confirmation window instead, the posts that went out are removed. From the composer, your full draft stays open.

Running **Post file as thread** again starts a new thread from the first post.

## Character counting

NoteTweet counts characters the way X does, so the number in NoteTweet matches what X accepts.

- Most Latin letters, numbers, and punctuation count as 1.
- CJK characters and emoji count as 2. An emoji built from several code points, such as a family or a flag, still counts as 2.
- Every link counts as 23, however long it is, because X shortens it. That includes bare domains such as `obsidian.md`.
- Text is normalized to Unicode NFC before counting.

In the composer, the counter appears on a card when 30 or fewer characters remain. With **Auto-split tweets** on, the card is marked once it goes past 280.

## How auto-split works

With **Auto-split tweets** on, NoteTweet splits long text into posts of up to 280 characters.
It prefers to break after a sentence that ends in `.`, `?`, or `!`, then at any whitespace.
It never breaks inside a link or an emoji.

Auto-split applies to selected text in the composer and to text you paste there.
It doesn't touch posts from a marked thread, and **Post selection as tweet** never splits.

Turn **Auto-split tweets** off to send posts up to 25,000 characters. X only accepts these on a paid plan.
With it off, the composer still shows the 280 counter, but it no longer blocks **Post**.

## Images

Each post can carry up to four images.
Supported formats are GIF, JPG, JPEG, PNG, WebP, BMP, and TIFF.

In the composer:

- Select the image icon on a card to choose an image from your vault.
- Paste an image from the clipboard. NoteTweet saves it to your attachment folder as `Pasted image <timestamp>.<ext>`, then attaches it.
- Select the **x** on a thumbnail to remove it.

Typing `![[photo.png]]` into a composer card posts that text literally. It doesn't attach the image.

In a note, image links in your selection or marked thread become attachments for that post:

```markdown
THREAD START

Our new reading nook.
![[nook.jpg]]

---

Before and after.
![[before.png]] ![[after.png]]

THREAD END
```

Both `[[image.png]]` and `![[image.png]]` work, with or without a `|` alias.
NoteTweet resolves the link from the note it's in, removes it from the post text, and attaches the file.
A link to an image that doesn't exist stops the post with `Could not find image 'nook.jpg' in the vault.`
Links to other files, like `[[Project notes]]`, stay in the text.

Scheduled posts are text only.

## After posting

The confirmation window, **Your tweet is live!** or **Your tweets are live!**, lists each post as a link to it on X.

- **Great!** closes the window.
- **Delete** asks for confirmation, then deletes every post in the window from X.

<img src="/screenshots/posted-confirmation.webp" alt="The Your tweets are live! window listing three posts as links, with Delete and Great! buttons." width="608" height="356" loading="lazy" decoding="async" class="screenshot narrow dark:sl-hidden">
<img src="/screenshots/posted-confirmation-dark.webp" alt="The Your tweets are live! window listing three posts as links, with Delete and Great! buttons." width="608" height="356" loading="lazy" decoding="async" class="screenshot narrow light:sl-hidden">

## Tag posted notes

Set **Tweet tag** in settings, for example `#tweeted`, to mark what you've posted.
When you close the confirmation window without deleting, NoteTweet finds each post's text in the active note and adds the tag after it:

```markdown
The best part is search. I find quotes in seconds instead of flipping through apps. #tweeted
```

<img src="/screenshots/tweet-tag-note.webp" alt="The thread note after posting, with a #tweeted tag after each of the three posts." width="900" height="610" loading="lazy" decoding="async" class="screenshot dark:sl-hidden">
<img src="/screenshots/tweet-tag-note-dark.webp" alt="The thread note after posting, with a #tweeted tag after each of the three posts." width="900" height="610" loading="lazy" decoding="async" class="screenshot light:sl-hidden">

The tag goes after the first match of each post's text, and only in the active Markdown note.
Nothing is added if you deleted the posts, or if the text doesn't appear in the note word for word.
That happens when NoteTweet split the text or you edited it in the composer.
NoteTweet matches against the text X sends back, so a post with a link may not match either, since X returns links in shortened form.
