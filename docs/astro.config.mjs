// @ts-check
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'astro/config';
import { createObsidianDocsConfig } from './src/obsidian-guide-theme/config/createObsidianDocsConfig.ts';

const here = (/** @type {string} */ path) => fileURLToPath(new URL(path, import.meta.url));

const site = createObsidianDocsConfig({
	name: 'NoteTweet',
	slug: 'notetweet',
	icon: { src: '/icon.svg' },
	tagline: 'Post tweets and threads to X from your Obsidian notes.',
	repoUrl: 'https://github.com/chhoumann/notetweet_obsidian',
	siteUrl: 'https://notetweet.obsidian.guide',
	editBaseUrl: 'https://github.com/chhoumann/notetweet_obsidian/edit/master/docs/',
	sidebar: [
		{ label: 'Start here', items: ['index', 'getting-started'] },
		{
			label: 'Use NoteTweet',
			items: ['posting-tweets-and-threads', 'accounts', 'scheduling'],
		},
		{ label: 'Reference', items: ['commands-and-settings', 'limits', 'troubleshooting'] },
	],
	head: [
		{ tag: 'meta', attrs: { property: 'og:image', content: 'https://notetweet.obsidian.guide/og.png' } },
		{ tag: 'meta', attrs: { name: 'theme-color', content: '#f8fafc', media: '(prefers-color-scheme: light)' } },
		{ tag: 'meta', attrs: { name: 'theme-color', content: '#0b131c', media: '(prefers-color-scheme: dark)' } },
	],
});

site.integrations?.push({
	name: 'notetweet-landing',
	hooks: {
		'astro:config:setup': ({ injectScript, updateConfig }) => {
			// Layers NoteTweet's palette over the synced theme without editing it.
			injectScript('page-ssr', `import ${JSON.stringify(here('./src/styles/site.css'))};`);
			// The landing demo imports the plugin's parser, which needs a stand-in for `obsidian`.
			updateConfig({ vite: { resolve: { alias: { obsidian: here('./src/landing/obsidian-stub.ts') } } } });
		},
	},
});

export default defineConfig(site);
