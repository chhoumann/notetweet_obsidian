// @ts-check
import { defineConfig } from 'astro/config';
import { createObsidianDocsConfig } from './src/obsidian-guide-theme/config/createObsidianDocsConfig.ts';

export default defineConfig(
	createObsidianDocsConfig({
		name: 'NoteTweet',
		slug: 'notetweet',
		icon: 'notetweet',
		tagline: 'Post tweets and threads to X from your Obsidian notes.',
		repoUrl: 'https://github.com/chhoumann/notetweet_obsidian',
		siteUrl: 'https://notetweet.obsidian.guide',
		editBaseUrl: 'https://github.com/chhoumann/notetweet_obsidian/edit/master/docs/',
		sidebar: [
			{ label: 'Start here', items: ['index', 'getting-started'] },
			{ label: 'Use NoteTweet', items: ['posting-tweets-and-threads', 'scheduling'] },
			{ label: 'Reference', items: ['commands-and-settings', 'troubleshooting'] },
		],
		// Screenshots come in light and dark pairs (Starlight's light:sl-hidden
		// and dark:sl-hidden classes pick one). The frame keeps a white Obsidian
		// window from melting into the light page. Modal-sized shots stay narrow.
		head: [
			{
				tag: 'style',
				content: `.sl-markdown-content img.screenshot {
	display: block;
	width: 100%;
	height: auto;
	border: 1px solid var(--og-line-strong);
	border-radius: var(--og-radius-lg);
}
.sl-markdown-content img.screenshot.narrow {
	max-width: 32rem;
}
:root[data-theme='light'] .sl-markdown-content img.screenshot.light\\:sl-hidden,
:root[data-theme='dark'] .sl-markdown-content img.screenshot.dark\\:sl-hidden {
	display: none;
}`,
			},
		],
	}),
);
