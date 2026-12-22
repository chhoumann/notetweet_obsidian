/** Clouds drawn as paragraphs: rows of rounded bars, broken into words. */

function random(seed: number) {
	let state = seed;
	return () => (state = (state * 16807) % 2147483647) / 2147483647;
}

interface Bar {
	x: number;
	y: number;
	width: number;
	opacity: number;
}

const ROW = 15;
const BAR = 8;

const svg = (width: number, height: number, bars: Bar[], extra = '') =>
	`<svg viewBox="0 0 ${width} ${height}" ${extra} fill="currentColor" aria-hidden="true">${bars
		.map(
			(b) =>
				`<rect x="${b.x.toFixed(1)}" y="${b.y}" width="${b.width.toFixed(1)}" height="${BAR}" rx="${BAR / 2}" opacity="${b.opacity.toFixed(2)}"/>`,
		)
		.join('')}</svg>`;

export function cloud(seed: number, width: number, rows: number): string {
	const next = random(seed);
	const bars: Bar[] = [];
	const lean = 0.35 + next() * 0.3;
	for (let row = 0; row < rows; row++) {
		const t = (row + 1) / rows;
		// A dome that spreads towards a flat base, with a short last line.
		const span = width * Math.sqrt(1 - (1 - t) ** 2) * (0.82 + next() * 0.18) * (row === rows - 1 ? 0.72 : 1);
		let x = Math.max(0, width * lean - span * lean);
		const end = Math.min(width, x + span);
		while (x < end - 12) {
			const word = Math.min(18 + next() * 74, end - x);
			bars.push({ x, y: row * ROW, width: word, opacity: 0.55 + t * 0.45 });
			x += word + 8;
		}
	}
	return svg(width, rows * ROW, bars);
}

/** The sky's lower edge: lines of text that thicken until they become the page. */
export function horizon(seed: number): string {
	const next = random(seed);
	const width = 2400;
	const tops = [0, 12, 24, 36, 47, 57, 66];
	const rows = tops.length;
	const bars: Bar[] = [];
	for (let row = 0; row < rows; row++) {
		const density = 0.16 + (row / (rows - 1)) * 0.8;
		let x = -next() * 60;
		while (x < width) {
			const word = 26 + next() * 120;
			if (next() < density) bars.push({ x, y: tops[row], width: word, opacity: 1 });
			x += word + (density > 0.8 ? 3 : 10);
		}
	}
	return svg(width, tops[rows - 1] + BAR, bars, 'preserveAspectRatio="xMidYMax slice"');
}
