import { importDraft, importSelection, MAX_MEDIA } from '../../../src/media';
import { analyzeTweetText, MAX_TWEET_LENGTH } from '../../../src/textAnalysis';
import { parseThread } from '../../../src/tweet';
import { urlSpans } from '../../../src/urlSpans';
import type { TFile } from './obsidian-stub';

/** The one image in the demo vault. */
const image: TFile = { path: 'bookshelf.png', name: 'bookshelf.png', extension: 'png' };
const resolve = (path: string) => (path === image.path ? image : null);

interface Post {
	text: string;
	images: number;
	length: number;
}

export type Preview = { posts: Post[]; error?: string };

/** What NoteTweet makes of a note: a marked thread as written, or other text auto-split. */
export function preview(note: string): Preview {
	const marked = /^ {0,3}THREAD (?:START|END)[ \t]*$/m.test(note);
	try {
		const drafts = marked
			? parseThread(note).map((text) => importDraft(text, resolve as never))
			: importSelection(note, resolve as never, true);
		const posts = drafts
			.map(({ text, attachments }) => ({
				text,
				images: attachments.length,
				length: analyzeTweetText(text).weightedLength,
			}))
			.filter(({ text, images }) => text.trim() || images);
		const over = posts.findIndex(({ length }) => length > MAX_TWEET_LENGTH);
		if (over >= 0) return { posts, error: `Post ${over + 1} is over ${MAX_TWEET_LENGTH} characters.` };
		const full = posts.findIndex(({ images }) => images > MAX_MEDIA);
		if (full >= 0) return { posts, error: `Post ${full + 1} has more than ${MAX_MEDIA} images.` };
		return { posts };
	} catch (error) {
		return { posts: [], error: (error as Error).message };
	}
}

const escape = (text: string) =>
	text.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);

function linkified(text: string): string {
	let html = '';
	let at = 0;
	for (const { start, end } of urlSpans(text)) {
		html += `${escape(text.slice(at, start))}<span class="nt-link">${escape(text.slice(start, end))}</span>`;
		at = end;
	}
	return html + escape(text.slice(at));
}

/** The ring fills as the post approaches 280. */
export function counter(length: number): string {
	const used = Math.min(length / MAX_TWEET_LENGTH, 1);
	const over = length > MAX_TWEET_LENGTH;
	return `<span class="nt-counter${over ? ' is-over' : ''}"><svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" /><circle cx="10" cy="10" r="8" pathLength="100" stroke-dasharray="${(used * 100).toFixed(1)} 100" /></svg><span>${length} / ${MAX_TWEET_LENGTH}</span></span>`;
}

const check =
	'<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.75" /></svg>';

export function postsHtml(posts: Post[], account: string): string {
	return posts
		.map(
			({ text, images, length }, index) =>
				`<li style="--i:${index}"><span class="nt-node"><span>${index + 1}</span>${check}</span><article><header>${escape(account)}</header><p>${linkified(text)}</p>${images ? `<div class="nt-images" data-count="${Math.min(images, MAX_MEDIA)}">${'<img src="/landing/bookshelf.webp" alt="Bookshelf illustration" width="960" height="540" />'.repeat(Math.min(images, MAX_MEDIA))}</div>` : ''}<footer>${counter(length)}</footer></article></li>`,
		)
		.join('');
}

/** The note with its thread syntax marked up, laid out exactly like the textarea above it. */
export function noteHtml(note: string): string {
	const lines = note.split('\n').map((line) => {
		if (/^ {0,3}(?:THREAD START|THREAD END|---)[ \t]*$/.test(line)) return `<mark>${escape(line)}</mark>`;
		return escape(line).replace(/!?\[\[[^\]\n]+\]\]/g, '<b>$&</b>');
	});
	return `${lines.join('\n')}\n`;
}
