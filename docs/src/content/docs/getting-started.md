---
title: Getting started
slug: getting-started
description: Check that your X app works with NoteTweet, install the plugin, link your four credentials, and send a first post.
---

You'll check your X app, install NoteTweet, and copy four values from X into Obsidian.

## Check your X app first

NoteTweet posts through an X developer app that belongs to you. Open the [X developer console](https://console.x.com) and look at your app's keys before you install anything.

<div class="outcomes">
<div>

**You can use it**

Your app shows an **API Key** and an **Access Token**.

</div>
<div>

**You can't use it**

Your app only shows a **Client ID**, or you don't have an app yet.

</div>
</div>

NoteTweet signs in with a method called OAuth 1.0a. X has [switched it off for new apps](https://docs.x.com/fundamentals/developer-apps), so creating one now won't help. X also plans to retire it for every app on March 31, 2027.

X charges you for each post made this way. In December 2026 that's $0.015, or $0.20 if the post has a link. See [X's current prices](https://docs.x.com/x-api/getting-started/pricing). NoteTweet itself is free.

## Install NoteTweet

You need Obsidian 1.13.4 or later, on desktop or mobile.

1. In Obsidian, open **Settings → Community plugins**. Turn community plugins on if they're off.
2. Select **Browse** and search for **NoteTweet**.
3. Select **Install**, then **Enable**.

## Get your four credentials

In the X developer console:

1. Set the app's permissions to **Read and write**.
2. Generate a new Access Token and Access Token Secret. A token keeps the permissions it was created with, so an older one may be read-only.
3. Copy the four values below. X shows each secret only once.

## Add your account in NoteTweet

Open **Settings → NoteTweet**, select **Add account**, and give it a name such as "Personal". Then put each value from X in its place:

<picture class="dark:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/settings-credentials-phone.webp" width="356" height="393"><img src="/screenshots/settings-credentials.webp" alt="The four credential rows in NoteTweet settings, numbered one to four: API key, API secret, Access token, and Access token secret." width="721" height="278" loading="lazy" decoding="async" class="shot"></picture>
<picture class="light:sl-hidden"><source media="(max-width: 40rem)" srcset="/screenshots/settings-credentials-phone-dark.webp" width="356" height="393"><img src="/screenshots/settings-credentials-dark.webp" alt="The four credential rows in NoteTweet settings, numbered one to four: API key, API secret, Access token, and Access token secret." width="721" height="278" loading="lazy" decoding="async" class="shot"></picture>

1. **API Key**, sometimes called Consumer Key
2. **API Key Secret**, sometimes called Consumer Secret
3. **Access Token**
4. **Access Token Secret**

For each row, select **Link...** and add a secret with the value from X. Obsidian asks you to name it, for example `x-api-key`. Linked rows show dots and a **Change** button, as above.

When all four are in, select **Test** next to **Connection**. It should say **Connected to X.** If it doesn't, [look up the message](/troubleshooting/#connection-test-fails).

## Send your first post

1. Open the command palette and run **NoteTweet: Post tweet**.
2. Write something.
3. Select **Post**.

This publishes to your real account. The next window links to the post and has a **Delete** button in case you were only testing.

Next, learn how to [write a thread in a note](/posting-tweets-and-threads/#post-a-thread-from-a-note).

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
