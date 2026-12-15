import { analyzeTweetText } from "./textAnalysis";

describe("analyzeTweetText", () => {
	it("matches X's documented weighted-count examples", () => {
		expect(analyzeTweetText("Hello, world! 👋").weightedLength).toBe(16);
		expect(analyzeTweetText("界").weightedLength).toBe(2);

		for (const emoji of ["👾", "🙋🏽", "👨‍🎤", "👨‍👩‍👧‍👦"]) {
			expect(analyzeTweetText(emoji).weightedLength).toBe(2);
		}
	});

	it("counts every valid URL as 23 regardless of source length", () => {
		expect(analyzeTweetText("https://example.com").weightedLength).toBe(23);
		expect(
			analyzeTweetText(`https://example.com/${"path/".repeat(100)}`)
				.weightedLength,
		).toBe(23);
	});

	it("normalizes canonically equivalent text before counting", () => {
		const composed = analyzeTweetText("café");
		const decomposed = analyzeTweetText("cafe\u0301");

		expect(composed.weightedLength).toBe(4);
		expect(decomposed.weightedLength).toBe(4);
		expect(decomposed.normalizedText).toBe(composed.normalizedText);
	});

	it("exposes only whole-URL and whole-grapheme split boundaries", () => {
		const family = "👨‍👩‍👧‍👦";
		const url = `https://example.com/${"a".repeat(200)}`;
		const analysis = analyzeTweetText(`A${family} ${url} Z`);
		const pieces = analysis.boundaries.map((boundary, index) => {
			const start = index === 0 ? 0 : analysis.boundaries[index - 1].index;
			return analysis.normalizedText.slice(start, boundary.index);
		});

		expect(pieces).toContain(family);
		expect(pieces).toContain(url);
		expect(analysis.boundaries.at(-1)?.weightedLength).toBe(
			analysis.weightedLength,
		);
	});

	it("uses Unicode-conformant boundaries around Gurmukhi virama", () => {
		const analysis = analyzeTweetText("\u0915\u0A4D\u0915");

		expect(analysis.boundaries.map(({ index }) => index)).toEqual([2, 3]);
	});
});

describe("emoji and URL boundaries", () => {
	it.each(["😶‍🌫️", "😮‍💨", "❤️‍🔥", "🫱🏾‍🫲🏼", "👩🏿‍🚀", "1️⃣", "1⃣", "🇩🇰"])(
		"counts %s as a single two-unit emoji", (emoji) => {
			expect(analyzeTweetText(emoji).weightedLength).toBe(2);
		},
	);

	it("keeps a Gurmukhi virama attached to the URL's last grapheme", () => {
		const analysis = analyzeTweetText("x.co\u0a4dक");
		expect(analysis.boundaries).toEqual([
			{ index: 5, weightedLength: 24 },
			{ index: 6, weightedLength: 25 },
		]);
	});

	it("keeps a prepended character attached to the start of a URL", () => {
		expect(analyzeTweetText("\u0600x.co").boundaries).toEqual([
			{ index: 5, weightedLength: 24 },
		]);
	});
});

// Frozen twitter-text 3.1.0 comparisons. The Unicode 17 corrections above
// intentionally differ from that release's emoji table.
describe("v3 weighted-length parity", () => {
	it.each([
		["@me #hello 世界", 15],
		["an email: foo@example.com", 25],
		["@foo.com #foo.com $foo.com", 26],
		["@x.co #x.co .x.co /x.co -x.co _x.co", 35],
		["＠https://x.co", 14],
		["＃https://x.co", 14],
		["hello世界example.com中国", 36],
		["See x.co and https://example.com/p.", 56],
		["क੍क", 3],
		["© ® ©️ ®️", 9],
		["✌🏿️", 4],
		["\r\n", 2],
		["\u10ff\u1100", 3],
		["\u1fff\u2000\u200d\u200e", 6],
		["\u200f\u2010\u201f\u2020", 6],
		["\u2031\u2032\u2037\u2038", 6],
	])("counts %j", (text, weight) => {
		expect(analyzeTweetText(text).weightedLength).toBe(weight);
	});

	it.each(["", "\ufeff", "\ufffe", "\uffff", "界".repeat(141)])(
		"rejects invalid text %j",
		(text) => expect(analyzeTweetText(text).valid).toBe(false),
	);
});
