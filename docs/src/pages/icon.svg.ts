import type { APIRoute } from 'astro';
import { brandMarks } from '../obsidian-guide-theme/lib/brand';

/** The shared NoteTweet mark in white on a cobalt tile. Header icon and favicon. */
export const GET: APIRoute = () =>
	new Response(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none"><rect width="32" height="32" rx="7.5" fill="#0b7bc1"/><g color="#fff" transform="translate(4.6 5) scale(1.12)">${brandMarks.notetweet.body}</g></svg>`,
		{ headers: { 'Content-Type': 'image/svg+xml' } },
	);
