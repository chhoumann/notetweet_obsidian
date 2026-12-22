---
title: Getting started
slug: getting-started
description: Check that your X app works with NoteTweet, install the plugin, link your four credentials, and send a first post.
---

Most of the setup happens in X's developer console.
You'll check your X app, install NoteTweet, and link four values from the app.

## Check your X app first

NoteTweet can only use an X developer app that **already has OAuth 1.0a turned on**.
OAuth 1.0a is the older way for apps to sign in to X. X has [disabled it for newly created apps](https://docs.x.com/fundamentals/developer-apps) and plans to retire it on March 31, 2027.

Open the [X developer console](https://console.x.com) and look at your app's keys:

- **You see an API Key and an Access Token.** Your app works with NoteTweet.
- **You only see a Client ID and Client Secret, or you have no app yet.** NoteTweet can't connect. Those belong to OAuth 2.0, which NoteTweet doesn't support.

X also charges for posting through its API.
In December 2026 a post costs $0.015, or $0.20 if it contains a link, paid from credits you buy in the console. Check [X's pricing page](https://docs.x.com/x-api/getting-started/pricing) for current rates. NoteTweet itself is free.

## Install NoteTweet

You need Obsidian 1.13.4 or later, on desktop or mobile.

1. In Obsidian, open **Settings → Community plugins**. Turn community plugins on if they're off.
2. Select **Browse** and search for **NoteTweet**.
3. Select **Install**, then **Enable**.

## Get your four credentials

In the developer console, set the app's permissions to **Read and write** before you copy anything.
An Access Token keeps the permissions it was created with, so if you change them, regenerate the Access Token and its secret.

Then copy these four values. X calls some of them by other names:

| NoteTweet           | X developer console                |
| ------------------- | ---------------------------------- |
| API key             | API Key, or Consumer Key           |
| API secret          | API Key Secret, or Consumer Secret |
| Access token        | Access Token                       |
| Access token secret | Access Token Secret                |

X shows each secret only once. If you lose one, regenerate it.

## Add your account in NoteTweet

1. Open **Settings → NoteTweet** and select **Add account**.
2. Give it a name you'll recognize, such as "Personal".
3. Next to **API key**, select **Link...** and add a secret with the value from X. Obsidian asks for a name for the secret, for example `x-api-key`.
4. Do the same for the other three.
5. Next to **Connection**, select **Test**.

<img src="/screenshots/settings-account.webp" alt="NoteTweet settings. Personal is the default account, Connection reads Connected to X, and all four credentials are linked and masked." width="717" height="794" loading="lazy" decoding="async" class="shot dark:sl-hidden">
<img src="/screenshots/settings-account-dark.webp" alt="NoteTweet settings. Personal is the default account, Connection reads Connected to X, and all four credentials are linked and masked." width="717" height="794" loading="lazy" decoding="async" class="shot light:sl-hidden">

You're done when it says **Connected to X.**
If it says anything else, [Troubleshooting](/troubleshooting/#connection-test-fails) covers each message.

## Send your first post

1. Open the command palette and run **NoteTweet: Post tweet**.
2. Write something.
3. Select **Post**.

This publishes to your real account. The window that appears next links to the post and has a **Delete** button in case you were only testing.

From here, learn how to [write a thread in a note](/posting-tweets-and-threads/#post-a-thread-from-a-note).

## Where your credentials live

The four values go in Obsidian's Secret Storage on this device. NoteTweet's own settings file, `data.json`, only records which secrets you linked, by name.

That has two effects:

- **Syncing your vault doesn't copy your credentials.** On each new device, open the account in settings and link the four secrets again.
- **Secrets are shared between vaults on the same device.** A key you added in one vault shows up in the list in another.

If Obsidian warns that secrets are stored unencrypted, set up your device's keychain before you add any.

## Install by hand

If you can't use the plugin browser, download `main.js`, `manifest.json`, and `styles.css` from the [latest release](https://github.com/chhoumann/notetweet_obsidian/releases/latest).
Put them in `.obsidian/plugins/notetweet/` inside your vault, then enable NoteTweet under **Settings → Community plugins**.

## Upgrading from an older NoteTweet

Early versions kept credentials in `data.json`. NoteTweet moves them to Secret Storage the first time it loads and puts them in an account called "Default".
The old copy is deleted only after the new one has been read back correctly.

If you used Secure Mode, NoteTweet needs your old password first. Open **Settings → NoteTweet** and select **Migrate now** under **Migrate credentials**.
