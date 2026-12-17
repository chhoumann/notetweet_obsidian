import { urlSpans } from "./urlSpans";

// URL entities captured with twitter-text 3.1.0. Compare exact substrings
// since a missing and a spurious link can cancel out in a weighted count.
describe("X URL extraction", () => {
	it.each([
		["café.dk", ["café.dk"]],
		["éx.co éx.co", ["x.co", "éx.co"]],
		["https://例子.中国/", ["https://例子.中国/"]],
		["http://example.com/中文", ["http://example.com/"]],
		["hello世界example.com中国t.co/a", ["example.com", "t.co/a"]],
		["例子.jp example.invalid", []],
		["a.b.com@test.com @x.co #x.co $x.co", []],
		["a_b.c.com", ["b.c.com"]],
		["https://a_b.c.com", ["https://a_b.c.com"]],
		["https://a_b.com", []],
		["https://x.co:8080/a?b=c#d", ["https://x.co:8080/a?b=c#d"]],
		["https://x.co/path?q=1&b=2.", ["https://x.co/path?q=1&b=2"]],
		["x.co?x=y", ["x.co"]],
		["https://x.co?x=y", ["https://x.co?x=y"]],
		["https://x.co/👍🏽", ["https://x.co/"]],
		["http://x.co/@name/", ["http://x.co/@name/"]],
		["[link](https://x.co/path_(a(b))).", ["https://x.co/path_(a(b))"]],
		["https://x.co/p?!", ["https://x.co/p"]],
		["https://t.co/abc-123", ["https://t.co/abc"]],
		["https://t.co/abc?amp=1", ["https://t.co/abc?amp=1"]],
		["https://t.co/" + "a".repeat(41), []],
		["https://" + "a".repeat(64) + ".com", []],
	])("detects links in %j", (text, urls) => {
		const links = Array.from(urlSpans(text), ({ start, end }) => text.slice(start, end));
		expect(links).toEqual(urls);
	});

	it("applies X's URL length budget including the reserved scheme", () => {
		const url = "https://x.co/".padEnd(4096 - "https://".length, "a");
		expect([...urlSpans(url)]).toEqual([{ start: 0, end: url.length }]);
		expect([...urlSpans(url + "a")]).toEqual([]);
	});
});

it("reuses the compiled host pattern across interleaved and abandoned scans", () => {
	const constructor = vi.fn();
	vi.stubGlobal(
		"RegExp",
		new Proxy(RegExp, {
			construct(target, args) {
				constructor(...args);
				return Reflect.construct(target, args);
			},
		}),
	);
	try {
		const scan = urlSpans("x.com/a example.org");
		expect(scan.next().value).toEqual({ start: 0, end: 7 });
		expect(urlSpans("a.co").next().value).toEqual({ start: 0, end: 4 });
		expect([...urlSpans("x.com")]).toEqual([{ start: 0, end: 5 }]);
		expect([...scan]).toEqual([{ start: 8, end: 19 }]);
		expect(constructor, "URL scans recompiled the host expression").not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
	}
});
