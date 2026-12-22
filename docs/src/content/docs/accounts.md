---
title: Using several X accounts
slug: accounts
description: Add more than one X account to NoteTweet, choose a default, and pick the account for each post.
---

You can add as many X accounts as you like, for example one for yourself and one for a project.

## Pick the account for a post

In the composer, use **Post from** at the top. It starts on your default account every time.

The two commands that skip the composer, **Post file as thread** and **Post selection as tweet**, always use the default account. If you're about to post for a different one, use the composer.

## Change the default

Open **Settings → NoteTweet** and choose a **Default account**. Until you change it, it's the first account you added.

## Add another account

Each account needs its own Access Token and Access Token Secret, because those decide which X account a post appears on.

The developer console only creates tokens for the X account that owns the app. So the simplest setup is one X app per account, each with [OAuth 1.0a already on](/getting-started/#check-your-x-app-first).

1. Sign in to the [X developer console](https://console.x.com) as the other account and copy its four values.
2. In **Settings → NoteTweet**, select **Add account** and name it.
3. Link the four values and select **Test**.

If you already have tokens for a second account under the same X app, link the same **API key** and **API secret** to both accounts in NoteTweet. Only the two token fields differ.

## Remove an account

Select **Remove** at the bottom of the account's settings. If it was the default, the first remaining account takes over.

Secrets you added and linked yourself stay in Obsidian's Secret Storage. To delete those too, open Obsidian's **Settings → Keychain**.

## Scheduled posts

**Post from** doesn't apply when you [schedule a post](/scheduling/). Your scheduler decides which account posts it.
