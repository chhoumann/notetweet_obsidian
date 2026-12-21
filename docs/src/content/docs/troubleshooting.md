---
title: Troubleshooting
slug: troubleshooting
description: Fix NoteTweet connection errors, rejected posts, thread markers, image uploads, scheduler requests, and credential migration.
---

NoteTweet reports problems as Obsidian notices.
When X rejects a request, the notice ends with the short error title X sent back, such as `Unauthorized` or `Forbidden`.

## Connection test fails

Select **Test** next to **Connection** in the account's settings group. It asks X who the account is, which needs read access only.

**Not connected. Link all four credentials.**
One of the four fields has no secret linked, or the linked secret is empty on this device.
Secret Storage doesn't sync, so a synced vault needs its secrets linked again on each device.

**Not connected: Unauthorized**
X didn't accept the signed request.

- Check that each value sits in the right field. The API Key Secret goes in **API secret**, not **Access token secret**.
- Look for a stray space or a missing character from copying.
- Regenerate the Access Token and Access Token Secret in the [X developer console](https://console.x.com), then link the new values.
- Check that the device clock is right. OAuth 1.0a signatures carry a timestamp, and X rejects ones that are far off.

**Not connected: Client Forbidden**
The app isn't allowed to use the X API v2. Older apps had to be attached to a Project in the developer console. Check the app's setup there, then regenerate its Access Token and Access Token Secret.

NoteTweet only works with X apps that have OAuth 1.0a enabled. X has disabled it for newly created apps, so a new app can't connect. See [Getting started](/getting-started/#check-your-x-app-first).

## The connection works, but posting fails

**Test** only reads, so it can pass while posts fail. A post X rejects shows `Failed to post tweet:` followed by X's reason.

**Forbidden**
The most common cause is a read-only Access Token.
Set the app's permissions to **Read and write**, then regenerate the Access Token and Access Token Secret. A token generated before the change stays read-only.
X also answers `Forbidden` when a post repeats one you already posted, so change the text and try again.

**UsageCapExceeded**
The app has used up its posting allowance for the period. Wait for it to reset, or change your X API plan.

**Too Many Requests**
You hit a rate limit. Wait a few minutes before posting again.

**Post 1 is over 280 characters.**
The post is too long for X's count, which weighs links, emoji, and CJK characters differently. See [Character counting](/posting-tweets-and-threads/#character-counting).

## Account messages

**NoteTweet: add an X account in settings first.**
There are no accounts. Add one under **Settings → NoteTweet → X accounts**.

**NoteTweet: that X account is not connected. Check its credentials in settings.**
The chosen account is missing at least one credential on this device. For the quick-post commands, that's the **Default account**.

## Threads from a note

**Post file as thread** names the note and the problem, for example `Could not parse a thread in Launch.md: Thread is missing a THREAD END marker.`

| Message                                                    | Fix                                                                                                                   |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `Thread is missing a THREAD START marker.`                 | Add `THREAD START` on its own line. Check that it isn't indented four or more spaces or inside a code block.          |
| `Thread is missing a THREAD END marker.`                   | Add `THREAD END` on its own line after the thread.                                                                    |
| `THREAD END appears before THREAD START.`                  | NoteTweet uses the first of each marker in the note. Move or remove the earlier `THREAD END`.                         |
| `Thread is empty. Add content between the thread markers.` | Write the posts between the markers.                                                                                  |
| `Tweet 2 is empty. Add content between thread separators.` | The numbered post has no text. Look for two `---` lines with nothing between them, or a `---` right next to a marker. |

**Open a Markdown note in this vault first.** means the active file isn't a Markdown note in this vault.

## Images

| Message                                          | Fix                                                                                                  |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `Could not find image 'photo.png' in the vault.` | Check the link's spelling, or that the file is still in the vault.                                   |
| `Post 1 has more than 4 images.`                 | X allows four images per post. Move the rest to another post.                                        |
| `A post can hold at most 4 images.`              | Same limit, in the composer.                                                                         |
| `Unsupported image type: image/heic.`            | Pasted images must be GIF, JPEG, PNG, WebP, BMP, or TIFF. Convert the image first.                   |
| `No image files found in your vault.`            | The image picker found nothing to attach. Add an image to the vault first.                           |
| `Could not upload 'photo.png': ...`              | X rejected the file. The text after the colon is X's reason, for example a file over X's size limit. |
| `X could not process the uploaded media.`        | X failed to process a GIF. Try a smaller or re-exported GIF.                                         |

NoteTweet uploads every image before it posts anything, so an image problem never leaves half a thread on X.

## A thread stopped partway

If X rejects a post in the middle of a thread, the notice says how many went out, for example `Posted 2 of 5, the rest failed: Forbidden`.
Close the confirmation window, and the composer offers the unsent posts as **Continue thread**, replying to the last live post.
See [Before anything goes live](/posting-tweets-and-threads/#before-anything-goes-live).

## Deleting posts

**Could not delete tweet(s).** means X refused at least one deletion. The notice before it gives X's reason.
Posts deleted before the failure stay deleted. Remove the rest on X.

## Scheduling

**Set a scheduler URL in settings first.**
Scheduling is on, but **Scheduler URL** is empty.

**Failed to schedule tweet: Scheduler request to /scheduleTweet failed with status 401.**
Your scheduler answered with something other than a 2xx status. A 401 usually means the **Scheduler password** doesn't match the server's. Other codes come from the server, so check its logs.

**Could not load scheduled tweets: ...**
The **Scheduled tweets** window couldn't reach the scheduler, or it answered with an error.

## Migrating older credentials

**Open settings to unlock and migrate your Secure Mode credentials.**
Your old credentials are encrypted. Open **Settings → NoteTweet**, select **Migrate now**, and enter your Secure Mode password.

**Could not decrypt your credentials - wrong password?**
The password didn't decrypt the stored credentials. Try again.

**Those credentials did not work. Check your password and try again.**
The password decrypted something, but X didn't accept it. NoteTweet keeps the encrypted copy.

**Credentials remain in plugin data. Retry migration in settings.**
Secret Storage didn't save the values. Your credentials are untouched. Check the device's keychain, then select **Migrate now**.
