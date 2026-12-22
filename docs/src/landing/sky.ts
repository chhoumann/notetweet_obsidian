/** Clouds drawn as lines of writing: a few heavy rounded strokes, ragged at both ends. */

type Row = { height: number; spans: [from: number, to: number][] };

const GAP = 8;

function rows(list: Row[]): string {
	let y = 0;
	let out = '';
	for (const { height, spans } of list) {
		for (const [from, to] of spans)
			out += `<rect x="${from}" y="${y}" width="${to - from}" height="${height}" rx="${height / 2}"/>`;
		y += height + GAP;
	}
	return out;
}

const shapes = {
	tall: {
		box: '0 0 560 124',
		rows: [
			{ height: 10, spans: [[228, 344]] },
			{ height: 14, spans: [[150, 404]] },
			{ height: 18, spans: [[84, 318], [334, 478]] },
			{ height: 22, spans: [[20, 540]] },
			{ height: 14, spans: [[0, 372], [390, 486]] },
		] as Row[],
	},
	flat: {
		box: '0 0 420 78',
		rows: [
			{ height: 10, spans: [[132, 262]] },
			{ height: 16, spans: [[48, 340]] },
			{ height: 20, spans: [[0, 236], [254, 420]] },
			{ height: 8, spans: [[70, 300]] },
		] as Row[],
	},
};

export const cloud = (shape: keyof typeof shapes): string =>
	`<svg viewBox="${shapes[shape].box}" fill="currentColor">${rows(shapes[shape].rows)}</svg>`;

/** Cloud banks along the sky's lower edge, as circles: centre x, radius. */
const near: [number, number][] = [
	[40, 58], [130, 84], [232, 60], [560, 44], [640, 74], [738, 54], [806, 34],
	[1120, 38], [1196, 62], [1286, 46], [1530, 48], [1626, 82], [1736, 104], [1850, 74], [1936, 44],
	[2230, 60], [2330, 88],
];
const far: [number, number][] = [
	[330, 66], [430, 92], [540, 64], [880, 52], [960, 78], [1050, 54],
	[1380, 60], [1470, 88], [2010, 66], [2110, 94], [2200, 60],
];
/** Lines of writing on the near clouds: x, distance above the base, length, weight. */
const writing: [number, number, number, number][] = [
	[84, 58, 96, 9], [66, 34, 138, 7], [596, 48, 84, 8], [578, 26, 126, 7],
	[1160, 38, 70, 7], [1680, 86, 104, 10], [1622, 58, 196, 9], [1600, 32, 160, 7], [2290, 52, 88, 8],
];
const WIDTH = 2400;
const SKY = 140;
const BASE = 28;

const bank = (circles: [number, number][], drop: number) =>
	circles.map(([x, r]) => `<circle cx="${x}" cy="${SKY + drop - r * 0.22}" r="${r}"/>`).join('');

/** The near bank and the ground are one flat shape in the page colour, so there is no seam to show. */
export const horizon = (): string =>
	`<svg viewBox="0 0 ${WIDTH} ${SKY + BASE}" preserveAspectRatio="xMidYMax slice"><g class="far">${bank(far, 6)}</g><g class="near">${bank(near, 8)}<rect y="${SKY - 6}" width="${WIDTH}" height="${BASE + 10}"/></g><g class="writing">${writing
		.map(([x, up, length, weight]) => `<rect x="${x}" y="${SKY - up}" width="${length}" height="${weight}" rx="${weight / 2}"/>`)
		.join('')}</g></svg>`;

export const plane = [
	'<path d="M124 0 0 46 40 62Z" fill="#fff"/>',
	'<path d="M124 0 40 62 48 102Z" fill="#79bdec"/>',
	'<path d="M124 0 48 102 64 73Z" fill="#4b9bd3"/>',
	'<path d="M124 0 60 70 98 104Z" fill="#d9eefc"/>',
].join('');

/** The shared NoteTweet mark from obsidian.guide, in its shades for a blue background. `public/icon.svg` has the standard ones. */
export const mark = [
	'<path fill="#4db7f6" d="M45 3L31 5L16.5 16.5L9 33L15 39L30 34L40 18Z"/>',
	'<path fill="#bfe2fa" d="M45 3L31 5L16.5 16.5L9 33L12 36Z"/>',
	'<path fill="#1ca0e1" d="M9 33L15 39L3 45Z"/>',
	'<path fill="#4db7f6" d="M3 45L9 42H34.5V46.5H3Z"/>',
].join('');
