---
title: Troubleshooting
slug: troubleshooting
description: What NoteTweet's messages mean and how to fix them, from failed connection tests to rejected posts, images, and scheduling.
tableOfContents:
  maxHeadingLevel: 2
---

Find the message you're seeing below. When the problem is on X's side, NoteTweet ends its message with the short reason X gave, such as “Unauthorized”.

## Connection test fails

### Link all four credentials

One of the four fields is empty, or its secret has no value on this device. Secret Storage doesn't sync, so this is normal on a new phone or computer. [Link the secrets again](/getting-started/#where-your-credentials-live).

### Unauthorized

X didn't recognize the credentials. Check these in order:

1. Each value is in the right field. The two secrets are easy to swap.
2. Nothing was cut off or added when you copied, such as a trailing space.
3. The values are current. Regenerating a token in the [X developer console](https://console.x.com) cancels the old one.
4. Your device's clock is right. X rejects requests with the wrong time.

If your app is new, it can't work with NoteTweet. See [Check your X app first](/getting-started/#check-your-x-app-first).

### Client Forbidden

X says your app isn't enrolled or doesn't have the access it needs. Look for a warning on the app's page in the developer console.

## Posting fails

The connection test only reads from X, so it can pass even when posting doesn't work.

### Forbidden

Either your token is read-only or the post is a repeat.

- **Read-only token:** set the app to **Read and write** in the developer console, then regenerate the Access Token and its secret and link the new ones. Changing the permission alone isn't enough.
- **Repeated post:** X refuses a post that matches a recent one. Change the wording.

### Credits or usage cap

X's API is paid from credits, and yours have run out or you've hit a cap. Check your balance and limits in the [developer console](https://console.x.com).

### Too Many Requests

You've posted a lot in a short time. Wait a few minutes. If a thread stopped halfway, [continue it](/posting-tweets-and-threads/#before-anything-goes-live) rather than starting again.

### Post 1 is over 280 characters

Shorten the post, or run **Post tweet** to have a long selection split for you. Links, emoji, and some scripts [count for more than one character](/limits/#character-counting).

### That X account is not connected

The account is missing a credential on this device. **Post file as thread** and **Post selection as tweet** use your **Default account**, so check that one.

## The composer

### The Post button is faded

A post is empty, over 280 characters, or you haven't added an account. The message at the bottom left of the composer says which post problem it is.

### Finish the empty post before adding another

There's already an empty card in the thread. Fill it in or delete it.

### My draft is gone

The composer doesn't keep drafts after you close it. Write threads [in a note](/posting-tweets-and-threads/#post-a-thread-from-a-note) and open them from there.

## Threads in a note

### Thread is missing a THREAD START or THREAD END marker

Both markers have to be there, in capitals, each on its own line. A marker inside a code block or indented by four or more spaces doesn't count.

### THREAD END appears before THREAD START

NoteTweet uses the first of each in the note. Look for a stray `THREAD END` higher up.

### Tweet 2 is empty

There's nothing between two `---` lines, or between a `---` and a marker. Remove the extra `---`.

### Open a Markdown note in this vault first

**Post file as thread** works on the note you have open. Click into the note and run it again.

## Images

### Could not find image

The link points to a file that isn't in your vault. Check the spelling, or drag the image in again.

### More than 4 images

NoteTweet sends up to [four images per post](/limits/#images). Move the rest to another post.

### Unsupported image type

You pasted a format X doesn't take, such as HEIC from an iPhone. Convert it to JPG or PNG.

### Could not upload

X rejected the file, and its reason follows the file name. Images can be [up to 5 MB and GIFs up to 15 MB](/limits/#images).

### X could not process the uploaded media

This happens with GIFs. X recommends at most 1280 × 1080 pixels and 350 frames. If it says it timed out waiting for X, try again.

## Tags and deleting

### The tag wasn't added

NoteTweet tags the note you have open, and only where the text matches word for word. Posts with links or images can be skipped. [Tag posted notes](/posting-tweets-and-threads/#tag-posted-notes) lists the reasons.

### Could not delete tweet(s)

X refused at least one deletion. The rest may already be gone, so check the thread on X and remove what's left there.

## Scheduling

### Set a scheduler URL first

Scheduling is on, but **Scheduler URL** is empty.

### Scheduler request failed with status 401

The **Scheduler password** doesn't match the one on your server. Any other number comes from your server too, so look in its logs.

## Old credentials

### Migrate your Secure Mode credentials

Your credentials are still encrypted by an old version. Open **Settings → NoteTweet**, select **Migrate now**, and enter your Secure Mode password.

### Could not decrypt your credentials, or they did not work

The password was wrong, or X no longer accepts the credentials it protected. Your encrypted copy is still there. If the password is lost, add a new account with fresh values from X.

### Credentials remain in plugin data

Obsidian couldn't save to Secret Storage. Nothing was lost. Check your device's keychain, then select **Migrate now** again.

## Still stuck

[Open an issue](https://github.com/chhoumann/notetweet_obsidian/issues) with the exact message, your Obsidian version, and what you did just before. Leave out your keys.
