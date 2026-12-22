---
title: Limits and counting
slug: limits
description: How NoteTweet counts characters, where it splits long text, and which images X accepts.
---

## Character counting

A post can have 280 characters. NoteTweet follows [X's counting rules](https://docs.x.com/fundamentals/counting-characters), so a post that fits here fits on X.

| Text                                   | Counts as |
| -------------------------------------- | --------- |
| Most letters, digits, and punctuation  | 1         |
| Any emoji                              | 2         |
| Chinese, Japanese, or Korean character | 2         |
| Any link, including bare `obsidian.md` | 23        |

In the composer, the counter shows up when 30 or fewer characters are left.

## Splitting long text

NoteTweet splits text over 280 characters into several posts when you:

- open the composer with a long selection
- paste long text into the composer

It breaks after a sentence when it can, and otherwise between words. It never cuts through a link or an emoji. If the text had images, they all go on the first post.

Nothing is split while you type, inside a [marked thread](/posting-tweets-and-threads/#post-a-thread-from-a-note), or by **Post selection as tweet**.

## Longer posts

If your X account has a paid plan with longer posts, turn off **Auto-split tweets** in settings. NoteTweet then accepts up to 25,000 characters per post and stops splitting.

## Images

| Limit           | Value                                     |
| --------------- | ----------------------------------------- |
| Images per post | 4                                         |
| Image size      | Up to 5 MB each                           |
| GIFs            | One per post, on its own, up to 15 MB     |
| Formats         | JPG, PNG, GIF, WebP                       |

The size and format limits come from [X](https://docs.x.com/x-api/media/introduction). NoteTweet also tries BMP and TIFF files, but X doesn't list them as supported.

`[[photo.png]]` attaches an image just like `![[photo.png]]`. Links to other notes stay in the text as they are.

Captions such as `![[photo.png|My desk]]` aren't sent as alt text. Add alt text on X if you need it.

## Marked threads

- Blank lines inside a post are kept. Blank lines next to a marker or `---` are dropped.
- Inside a code block, markers and `---` count as ordinary text.
- If you open the composer with only one of the two markers selected, NoteTweet treats everything as plain text, marker included.
