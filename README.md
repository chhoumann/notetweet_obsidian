## NoteTweet for Obsidian

This plugin allows you to post to X (formerly Twitter) directly from Obsidian.

[![Release](https://img.shields.io/github/v/release/chhoumann/notetweet_obsidian?style=for-the-badge)](<>)
[![Github All Releases](https://img.shields.io/github/downloads/chhoumann/notetweet_obsidian/total.svg?style=for-the-badge&logo=appveyor)](<>)

### Features

- **Composer** (`Post tweet`) - a modal for writing single tweets or threads. It pre-fills from your current selection: a `THREAD START`/`THREAD END` block becomes a pre-split thread, and other text is auto-split for you.
- **Post selection as tweet** - posts the current editor selection as a single tweet, immediately.
- **Post file as thread** - parses the first `THREAD START`/`THREAD END` block in the active note and posts it as a thread.
- **Multiple X accounts** - define named accounts, choose one in the composer, and set the default used by quick-post commands.
- **Credentials** - link X credentials from Obsidian's built-in Secret Storage.
- **Auto-split** - long text is split into a thread at 280 characters (toggle in settings). Disabling it allows longer tweets, which require a paid X plan.
- **Images** - use the image picker or paste an image in the composer. In Markdown notes, use `[[photo (1).png]]` or `![[photo (1).png]]`. The composer treats typed links as plain text. Scheduled posts are text only.
- **Tweet tag** - optionally append a tag to your note after posting, so you can keep track of what you've tweeted.
- **Delete/undo** - after posting, a modal lets you delete the tweets you just posted.
- **Scheduling** (optional, advanced) - post on a schedule through a self-hosted scheduler. Follow [this guide](./GuideToSettingUpScheduler.md) to set it up.

Feel free to recommend features!

![8jE9wvKuls](https://user-images.githubusercontent.com/29108628/109525702-16c97180-7ab2-11eb-8bc0-3c4bc79a6b7a.gif)

## How to use

### Installation

This plugin has been added to the community plugin browser in Obsidian. You can get it from there.

If you want to watch a video on how to set up this plugin, click [here](https://www.youtube.com/watch?v=jx09b1Ien3Q).

#### Manual Installation

_Please note that these steps are not necessary anymore. You can get the plugin from the community plugin browser. Just install from there and jump to Setup._

1. Go to [Releases](https://github.com/chhoumann/notetweet_obsidian/releases) and download the ZIP file from the latest release.
2. This ZIP file should be extracted in your Obsidian plugins folder. If you don't know where that is, you can go to `Community Plugins` inside Obsidian. There is a folder icon on the right of `Installed Plugins`. Click that and it opens your plugins folder.
3. Extract the contents of the ZIP file there.
4. Proceed to Setup

#### Setup

1. Go to [developer.x.com](https://developer.x.com) and sign up for a developer account if you haven't already.
2. Create a new App in the [Developer Portal](https://developer.x.com/en/portal/dashboard). New apps created at developer.x.com are automatically placed inside a Project, which is **required** for the X API v2. (A legacy, non-Project app causes a 403 `Client Forbidden` with reason `client-not-enrolled` - see Troubleshooting.)
3. On app creation you're shown the **API Key**, the **API Key Secret**, and a Bearer Token. Copy the API Key and API Key Secret - the portal names these differently than the plugin's fields:
   - **API Key** = your Consumer Key
   - **API Key Secret** (some UIs call it **Secret Key**) = your Consumer Secret
   - The **Access Token** and **Access Token Secret** are **not** shown here - you generate them in the next step.
4. Enable posting and generate the user tokens (this is the extra step people miss):
   - In the app's **Settings** tab, open **User authentication settings** and click **Edit**.
   - Enable **OAuth 1.0a**, set **App permissions** to **Read and write**, then **Save**.
   - To save, X also requires a **Callback URI / Redirect URL**, a **Website URL**, and a **Type of App**. The plugin uses OAuth 1.0a with the Access Token below and never uses the callback redirect, so any valid values work: put `https://github.com/chhoumann/notetweet_obsidian` in both URL fields and pick **Web App, Automated App or Bot** for the type.
   - Open the **Keys and tokens** tab, find **Access Token and Secret**, and click **Generate**. This gives you the **Access Token** and **Access Token Secret**.
   - If you change App permissions _after_ generating the Access Token, regenerate the Access Token - otherwise it stays read-only.
5. In NoteTweet settings, add a named X account. Choose **Link** beside each of the four fields. Select an existing secret or choose **Add secret**, give it a name and paste its value. Save each link, then click **Test** to check the account with X.

**Important Notes:**

- Credentials are shown only once in the developer portal - if you lose them, regenerate new ones.
- Ensure your App has **Read and write** permissions, not just Read, and regenerate the Access Token after changing permissions.
- Your App must be attached to a Project (required for X API v2). New apps are enrolled automatically; legacy apps must be attached manually.

Each account has its own connection test, which shows the exact reason X returned when verification fails (for example the `client-not-enrolled` message).

### Credentials & security

NoteTweet requires **Obsidian 1.13.4 or newer**. The plugin saves account names, IDs, your default account and linked secret names in `data.json`. The four values live in Obsidian Secret Storage on each device. If Obsidian warns that secrets are unencrypted, check the device's keychain before adding credentials.

**Upgrading** - On load, NoteTweet imports older plaintext credentials into a named account. It reads each value back from Secret Storage before removing the old fields. If storage fails, the original credentials remain in the plugin data. Retry with **Migrate now** in settings. Old Secure Mode vaults still need that button and the original password. Existing named accounts and your default selection are preserved.

## Composer

Run the `Post tweet` command to open the composer, where you can choose a named X account and craft threads or single tweets. The configured default account is selected initially. If you have text selected, it is ported into the composer automatically: a `THREAD START`/`THREAD END` block opens as a pre-split thread, and any other text is auto-split into tweets when it exceeds 280 characters. You can also paste text in, and anything longer than 280 characters is split for you. The composer has a **Post** button, and a **Schedule** button when scheduling is enabled.

### Composer Shortcuts

- `Backspace` to delete an empty post
- `Alt + Enter` (or `Enter` at the character limit) to start a new post
- Three line breaks in a row also start a new post
- `Shift + Enter` to insert a post above
- `Ctrl + Enter` to insert a post below
- `Ctrl + ArrowUp` / `Ctrl + ArrowDown` to focus the post above / below
- `Ctrl + Shift + ArrowUp` / `Ctrl + Shift + ArrowDown` to move the current post up / down
- `Ctrl + Shift + Delete` to delete the focused post

## Quick posts

Single tweets are simple. Select some text and run the `Post selection as tweet` command to post it immediately through the default account configured in NoteTweet settings.

To post a thread straight from a note, run the `Post file as thread` command. It detects the first `THREAD START`/`THREAD END` block in the active note and posts it through the same default account.

NoteTweet checks all posts and uploads all images before sending the first post. If X accepts only part of a thread, dismiss the confirmation to continue with the unsent posts under the same account. Keep the composer open to retry. Running the file command again starts a new thread.

**Threads** have a specific format. Only the first thread block in a file is detected.

Format:

```
THREAD START

Here you can type the first tweet in your thread.

Spacing is fine.

---
Separation between tweets is done using a line containing only three dashes - just like you see above.

---
Enjoy!

THREAD END
```

Threads must start with `THREAD START` and end with `THREAD END`, and individual tweets are separated by a line containing only `---`.

## Preview from the Obsidian CLI

```sh
obsidian notetweet:preview path="Drafts/Launch.md"
obsidian notetweet:preview path="Drafts/Launch.md" thread
```

Omit `path` to preview the active vault note. The first command splits plain text at 280 weighted characters. The `thread` flag checks the first marked thread and keeps each post intact, including oversized posts. Both return JSON with the text, X-weighted length and validity of each post. Invalid thread structure returns an `error` field. Preview reads the note as text, leaves it unchanged and makes no network requests.

## Scheduling Posts

Scheduling is optional and advanced. The self-hosted scheduler owns its own X credentials and therefore its own posting identity. Choosing an account in NoteTweet affects immediate posting only - a scheduled post is always sent by the account configured on the scheduler server. Follow [this guide](./GuideToSettingUpScheduler.md) to set it up.

## Troubleshooting

### Not connected - 403 `Client Forbidden` (`client-not-enrolled`)

This is the most common setup failure. It means the app your credentials come from is **not attached to a Project**, so it isn't enrolled to use the X API v2 write endpoints. The plugin surfaces this exact reason in the connection status.

To fix it:

1. In the [Developer Portal](https://developer.x.com/en/portal/dashboard), either create a **fresh app** (new apps are automatically enrolled in a Project) or attach your existing app to a Project.
2. Regenerate your **Access Token and Secret** (Keys and tokens -> Access Token and Secret -> Generate), since the tokens are tied to the app.
3. Link the updated credentials in NoteTweet settings and click **Test**.

### Posting fails with 403 even though you're connected

The connection indicator uses a _read_ call, so it stays green even when your app can't _write_. A 403 when you hit **Post** almost always means one of:

- **Your Access Token is read-only.** If the app was Read-only when the token was generated (or you switched to **Read and write** afterwards without regenerating), the token can read but not post. Set **App permissions = Read and write**, then **regenerate the Access Token and Secret** and paste the new ones in - this is the fix in the large majority of cases.
- **You hit the free tier's monthly write cap.** X returns a 403 (`UsageCapExceeded`) once you exceed it; wait for the reset or raise your access tier.
- **Duplicate content.** X rejects an identical post; change the text.

The failure notice shows X's own reason, and the full payload is logged to the developer console (`Post request failed: code=… data=…`) so you can tell these apart.

### Authentication Error (401)

If you're seeing "TypeError: Cannot read properties of undefined (reading 'data')" or authentication errors even though the plugin shows as "connected":

1. **Verify your X app is attached to a Project**
   - Go to [developer.x.com](https://developer.x.com)
   - Navigate to your app settings
   - Ensure your app is attached to a Project (required for X API v2)

2. **Check your system clock**
   - Authentication can fail if your system time is incorrect
   - Ensure your computer's clock is synchronized

3. **Regenerate your access tokens**
   - In the X Developer Portal, regenerate your Access Token & Secret
   - Update the plugin settings with the new tokens

4. **Verify app permissions**
   - Your X app must have "Read and Write" permissions
   - If you recently changed permissions, regenerate your tokens

5. **Check for token expiration**
   - X API tokens can expire after extended periods of non-use
   - Simply regenerating them often resolves this issue

6. **Check your access tier and usage limits**
   - The free tier can post (write), so it works for most use cases. (Basic is a separate paid tier - you don't need it just to post.)
   - Check your usage limits in the developer portal if you're hitting rate limits

### Common Issues

- **Media upload failures**: Ensure your image files are in a supported format (gif, jpg, jpeg, png, webp, bmp) and accessible in your vault.
