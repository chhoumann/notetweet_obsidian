import type { TFile } from "obsidian";
import { MAX_TWEET_LENGTH, trimTweetPadding, tweetBoundaries } from "./textAnalysis";

export { MAX_TWEET_LENGTH };

// X's longer post limit: https://help.x.com/en/using-x/how-to-post
export const MAX_LONG_POST_LENGTH = 25_000;

export interface TweetDraft {
	text: string;
	attachments: TFile[];
}

export const THREAD_START = "THREAD START";
export const THREAD_END = "THREAD END";

/** A tweet stored by the self-hosted scheduler. `postat` matches the server field. */
export interface ScheduledTweet {
	id: string;
	content: string[];
	postat: number;
}

/**
 * Outcome of the compose modal. `content` holds one entry per tweet in the
 * thread. When `postAt` is set, the caller should schedule rather than post.
 */
export interface ComposeResult {
	content: TweetDraft[];
	lastPostedId?: string;
	/** Named account selected for immediate posting. Omitted for scheduling. */
	accountId?: string;
	postAt?: number;
}

/**
 * Extract the tweets of a thread delimited by `THREAD START` / `THREAD END`,
 * split on a `---` line. Structural lines may have up to three leading spaces
 * plus trailing spaces or tabs, matching Markdown's non-code indentation, and
 * use LF or CRLF newlines. Marker-like lines inside fenced or indented code are
 * content, not structure.
 *
 * Blank lines directly beside a marker or separator are structural padding and
 * are removed. Every other body character is preserved. Missing, reversed, and
 * empty thread structures are rejected instead of producing malformed posts.
 */
export function parseThread(text: string): string[] {
	const lines = text.split(/\r\n|\n|\r/);
	const structuralLines = linesOutsideFencedCode(lines);
	const startIndex = lines.findIndex(
		(line, index) => structuralLines[index] && isStructuralLine(line, THREAD_START),
	);
	const endIndex = lines.findIndex(
		(line, index) => structuralLines[index] && isStructuralLine(line, THREAD_END),
	);

	if (startIndex === -1) {
		throw new Error("Thread is missing a THREAD START marker.");
	}
	if (endIndex === -1) {
		throw new Error("Thread is missing a THREAD END marker.");
	}
	if (endIndex < startIndex) {
		throw new Error("THREAD END appears before THREAD START.");
	}

	const segments: string[][] = [[]];
	for (let index = startIndex + 1; index < endIndex; index++) {
		const line = lines[index];
		if (structuralLines[index] && isStructuralLine(line, "---")) {
			segments.push([]);
		} else {
			segments[segments.length - 1].push(line);
		}
	}

	const normalized = segments.map(trimStructuralBlankLines);
	if (normalized.length === 1 && normalized[0].length === 0) {
		throw new Error("Thread is empty. Add content between the thread markers.");
	}

	return normalized.map((linesInTweet, index) => {
		if (linesInTweet.length === 0) {
			throw new Error(`Tweet ${index + 1} is empty. Add content between thread separators.`);
		}
		return linesInTweet.join("\n");
	});
}

/** Match a whole structural line without reclassifying Markdown indented code. */
function isStructuralLine(line: string, structure: string): boolean {
	const leadingSpaces = /^ */.exec(line)?.[0].length ?? 0;
	if (leadingSpaces > 3) return false;
	return line.slice(leadingSpaces).replace(/[ \t]+$/, "") === structure;
}

type Fence = { character: "`" | "~"; length: number };

/** Mark lines whose Markdown position is outside a backtick or tilde fence. */
function linesOutsideFencedCode(lines: string[]): boolean[] {
	const outside: boolean[] = [];
	let fence: Fence | null = null;

	for (const line of lines) {
		outside.push(fence === null);
		if (fence) {
			if (closesFence(line, fence)) fence = null;
		} else {
			fence = opensFence(line);
		}
	}

	return outside;
}

function opensFence(line: string): Fence | null {
	const match = /^[ \t]{0,3}(`{3,}|~{3,})/.exec(line);
	if (!match) return null;
	return {
		character: match[1][0] as Fence["character"],
		length: match[1].length,
	};
}

function closesFence(line: string, fence: Fence): boolean {
	const match = /^[ \t]{0,3}(`{3,}|~{3,})[ \t]*$/.exec(line);
	return match?.[1][0] === fence.character && match[1].length >= fence.length;
}

function trimStructuralBlankLines(lines: string[]): string[] {
	let start = 0;
	let end = lines.length;
	while (start < end && lines[start].trim() === "") start++;
	while (end > start && lines[end - 1].trim() === "") end--;
	return lines.slice(start, end);
}

/**
 * Split text into posts within X's weighted limit. Sentence and whitespace
 * boundaries are preferred, while official URL entities and Unicode graphemes
 * remain indivisible. Text is normalized to NFC, matching X's counting rules.
 */
export function splitIntoTweets(text: string, maxLength: number = MAX_TWEET_LENGTH): string[] {
	if (!Number.isFinite(maxLength) || maxLength <= 0) {
		throw new RangeError("Tweet length must be a positive number.");
	}

	const limit = Math.min(maxLength, MAX_TWEET_LENGTH);
	let remaining = text.normalize("NFC");
	if (fits(remaining, limit)) return remaining.trim() ? [remaining] : [];

	const chunks: string[] = [];
	remaining = trimTweetPadding(remaining);
	while (remaining) {
		const end = nextBreak(remaining, limit);
		chunks.push(trimTweetPadding(remaining.slice(0, end)));
		remaining = trimTweetPadding(remaining.slice(end));
	}
	return chunks;
}

/** A cut can expose a new URL at either end of the resulting post. */
function nextBreak(text: string, limit: number): number {
	const ends: number[] = [];
	let sentence = 0;
	let whitespace = 0;
	let previous = 0;

	for (const { index, weightedLength } of tweetBoundaries(text)) {
		if (weightedLength > limit) break;
		if (index === text.length) return index;
		if (/^\s+$/u.test(text.slice(previous, index))) {
			whitespace = index;
			if (/[.?!]/.test(text[previous - 1])) sentence = index;
		}
		ends.push(index);
		previous = index;
	}

	// Whitespace separates URL entities, so dropping it preserves the count.
	if (sentence) return sentence;
	if (whitespace) return whitespace;

	// A hard wrap can turn "x.cox" into "x.co". Recount the actual prefix,
	// backing up only along safe boundaries in the original text.
	while (ends.length) {
		const end = ends.pop()!;
		const candidate = text.slice(0, end);
		if (!candidate.includes(".") || fits(candidate, limit)) return end;
	}
	throw new Error("A single URL or grapheme exceeds the tweet length limit.");
}

function fits(text: string, limit: number): boolean {
	for (const { weightedLength } of tweetBoundaries(text)) {
		if (weightedLength > limit) return false;
	}
	return true;
}
