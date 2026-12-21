---
title: Getting started
slug: getting-started
description: Install NoteTweet, link your X app credentials from Obsidian Secret Storage, test the connection, and post your first tweet.
---

You need three things to post from Obsidian: NoteTweet, an X developer app with OAuth 1.0a enabled, and the four credentials from that app.

## Check your X app first

NoteTweet signs its requests to the X API with OAuth 1.0a.
X has disabled OAuth 1.0a for apps created in its developer console, and plans to retire it on March 31, 2027 ([X developer docs](https://docs.x.com/fundamentals/developer-apps)).

That leaves one working path today: an existing X app that already has OAuth 1.0a enabled.
If you only have a newly created app, NoteTweet can't connect to it.

## Install NoteTweet

NoteTweet needs Obsidian 1.13.4 or later. It runs on desktop and mobile.

1. In Obsidian, open **Settings → Community plugins**.
2. If community plugins are turned off, turn them on.
3. Select **Browse** and search for NoteTweet.
4. Select **Install**, then **Enable**.

To install by hand, download `main.js`, `manifest.json`, and `styles.css` from the [latest release](https://github.com/chhoumann/notetweet_obsidian/releases/latest).
Put them in `.obsidian/plugins/notetweet/` inside your vault, then enable NoteTweet under **Settings → Community plugins**.

## Get your four credentials

Open your app in the [X developer console](https://console.x.com).
NoteTweet needs four values, and X names two of them differently:

| NoteTweet field     | Name in the X console                        |
| ------------------- | -------------------------------------------- |
| API key             | API Key (also called Consumer Key)           |
| API secret          | API Key Secret (also called Consumer Secret) |
| Access token        | Access Token                                 |
| Access token secret | Access Token Secret                          |

The app's permissions must be **Read and write**.
With Read only, X lets NoteTweet check the connection but rejects every post.

The Access Token takes its permissions from the moment you generate it.
If you switch the app to Read and write afterwards, regenerate the Access Token and Access Token Secret.

X shows each secret once. If you lose one, regenerate it.

## Add your account in NoteTweet

1. Open **Settings → NoteTweet**.
2. Under **X accounts**, select **Add account**. NoteTweet creates a group called "Account 1".
3. Rename it in **Account name** if you like, for example `@yourhandle`.
4. Beside **API key**, select **Link...**. Choose an existing secret, or add a new one with a name and the value from X.
5. Do the same for **API secret**, **Access token**, and **Access token secret**.
6. Next to **Connection**, select **Test**.

Once a field is linked, it shows the masked secret, a button to unlink it, and **Change**.

<img src="/screenshots/settings-account.webp" alt="NoteTweet settings with @readingnotes as the default account. All four credential fields are linked to secrets and show Change buttons, and Connection reads Not checked." width="729" height="809" loading="lazy" decoding="async" class="screenshot dark:sl-hidden">
<img src="/screenshots/settings-account-dark.webp" alt="NoteTweet settings with @readingnotes as the default account. All four credential fields are linked to secrets and show Change buttons, and Connection reads Not checked." width="729" height="809" loading="lazy" decoding="async" class="screenshot light:sl-hidden">

When the four values work, the status reads **Connected to X.**
Anything else shows X's reason, for example `Not connected: Unauthorized`. See [Troubleshooting](/troubleshooting/) for what each one means.

The first account you add becomes the default account. The quick-post commands always use it.

## Where your credentials live

The four values live in Obsidian's Secret Storage on this device, never in the plugin's `data.json`.
NoteTweet's `data.json` holds only account names, account IDs, the default account, and the names of the secrets you linked.

Secret Storage belongs to the device, so a synced vault brings the account names along but not the values.
On each new device, link the four secrets again.
Secret Storage is shared by every vault on a device, so a secret you added in one vault shows up in the picker in another.

If Obsidian warns that secrets are stored unencrypted, check the device's keychain before adding credentials.

## Post your first tweet

1. Run **NoteTweet: Post tweet** from the command palette.
2. Check that **Post from** shows your account.
3. Type your post.
4. Select **Post**.

The confirmation window, **Your tweet is live!**, links to the post on X.
Select **Great!** to close it, or **Delete** to take the post down again.

To post a thread from a note instead, see [Posting tweets and threads](/posting-tweets-and-threads/).

## Upgrading from an older NoteTweet

Older versions kept credentials in `data.json`.
When NoteTweet loads, it moves plaintext credentials into Secret Storage and creates a named account for them.
It reads each value back before it deletes the old copy, so a failed write leaves your credentials where they were.

If you used Secure Mode, open **Settings → NoteTweet** and select **Migrate now** under **Migrate credentials**.
Enter your Secure Mode password. NoteTweet checks the decrypted credentials with X before it replaces the encrypted copy.
