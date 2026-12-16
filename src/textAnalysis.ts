import { urlSpans } from "./urlSpans";

export const MAX_TWEET_LENGTH = 280;

export interface TextBoundary {
	/** UTF-16 index immediately after this indivisible URL or grapheme. */
	index: number;
	/** X-weighted length from the beginning of the normalized text. */
	weightedLength: number;
}

export interface TweetTextAnalysis {
	normalizedText: string;
	weightedLength: number;
	valid: boolean;
	boundaries: TextBoundary[];
}

const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });

/** Trim only whole whitespace graphemes, keeping any attached marks. */
export function trimTweetPadding(text: string): string {
	const trimmed = text.trim();
	if (!trimmed || trimmed === text) return trimmed;
	const start = text.length - text.trimStart().length;
	const segments = graphemes.segment(text);
	const first = segments.containing(start)!;
	const last = segments.containing(start + trimmed.length - 1)!;
	return text.slice(first.index, last.index + last.segment.length);
}

// https://github.com/twitter/twitter-text/blob/v3.1.0/config/v3.json
// Weights are expressed in whole units (100 / 100 and 200 / 100).
const singleWeight = /^[\u0000-\u10ff\u2000-\u200d\u2010-\u201f\u2032-\u2037]$/u;

// Prefer the runtime's RGI emoji set. Safari before 17 has Segmenter but
// lacks RegExp Unicode sets, so recognize the component sequences there.
const pictograph = String.raw`\p{Extended_Pictographic}\ufe0f?\p{Emoji_Modifier}?`;
const tokens =
	"unicodeSets" in RegExp.prototype
		? new RegExp(String.raw`\p{RGI_Emoji}|[0-9#*]\u20e3|.`, "gsv")
		: new RegExp(
				[
					/[0-9#*]\ufe0f?\u20e3/u.source,
					/\p{Regional_Indicator}{2}/u.source,
					/\u{1f3f4}[\u{e0020}-\u{e007e}]+\u{e007f}/u.source,
					String.raw`${pictograph}(?:\u200d${pictograph})*`,
					".",
				].join("|"),
				"gsu",
			);

function graphemeWeight(segment: string): number {
	if (segment.length === 1) return singleWeight.test(segment) ? 1 : 2;
	let weight = 0;
	for (const token of segment.match(tokens) ?? []) {
		weight += singleWeight.test(token) ? 1 : 2;
	}
	return weight;
}

/** URL spans and grapheme clusters can overlap. Only split outside both. */
export function* tweetBoundaries(normalizedText: string): Generator<TextBoundary> {
	const urls = urlSpans(normalizedText);
	let url = urls.next().value;
	let weightedLength = 0;
	for (const { index, segment } of graphemes.segment(normalizedText)) {
		const end = index + segment.length;
		if (url && url.start < end) {
			if (index <= url.start) {
				weightedLength += graphemeWeight(normalizedText.slice(index, url.start)) + 23;
			}
			if (end < url.end) continue;
			weightedLength += graphemeWeight(normalizedText.slice(url.end, end));
			url = urls.next().value;
		} else {
			weightedLength += graphemeWeight(segment);
		}
		yield { index: end, weightedLength };
	}
}

export function analyzeTweetText(text: string): TweetTextAnalysis {
	const normalizedText = text.normalize("NFC");
	const boundaries = Array.from(tweetBoundaries(normalizedText));
	const weightedLength = boundaries.at(-1)?.weightedLength ?? 0;
	return {
		normalizedText,
		weightedLength,
		valid:
			weightedLength > 0 &&
			weightedLength <= MAX_TWEET_LENGTH &&
			!/[\ufeff\ufffe\uffff]/u.test(normalizedText),
		boundaries,
	};
}
