import { tlds } from "./tlds";

// X recognizes international domains after a scheme. Bare links need Latin
// labels so a link embedded in CJK text doesn't swallow the surrounding words.
const latin = String.raw`a-z0-9\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024fɓɔɖɗəɛɣɨɯɲʉʋʻ\u0300-\u036f\u1e00-\u1eff`;
// The bare-link prefix and TLD lookahead follow X's URL conformance tests.
// DNS limits each label to 63 bytes, including any IDNA encoding.
const suffix = `(?:${tlds.join("|")}|xn--[a-z0-9-]+)(?![a-z0-9@+-])`;
const label = String.raw`[\p{L}\p{M}\p{N}\p{So}_-]+\.`;
const explicitHost = String.raw`(?:^|[^a-z0-9@＠$#＃\ufeff\ufffe\uffff])(https?://)((?:${label})+${suffix})`;
const bareHost = String.raw`(?:[^a-z0-9@$#_./\ufeff\ufffe\uffff-]|^)((?:[${latin}_-]{1,63}\.)+${suffix})`;
const pattern = new RegExp(`${explicitHost}|${bareHost}`, "giu");

const pathLetters = String.raw`${latin}\u0400-\u04ff`;
const pathChar = new RegExp(`[${pathLetters}!*';:=+,.$/%#\\[\\]–_~@|&-]`, "i");
const pathEnd = new RegExp(`[${pathLetters}+=_#/-]`, "i");
const query = /^\?[a-z0-9!?*'@();:&=+$/%#[\]_.,~|-]*[a-z0-9_&=#/-]/i;

/** Return the last complete path component, excluding unmatched punctuation. */
function pathLength(path: string): number {
	let end = 0;
	let depth = 0;
	for (let i = 0; i < path.length; i++) {
		const char = path[i];
		if (char === "(") {
			if (++depth > 2) break; // X permits one nested pair.
		} else if (char === ")") {
			if (!depth || path[i - 1] === "(") break;
			if (--depth === 0) end = i + 1;
		} else if (!pathChar.test(char)) {
			break;
		} else if (!depth && pathEnd.test(char)) {
			end = i + 1;
		}
	}
	return end;
}

function validDomain(domain: string): boolean {
	// Underscores are allowed only inside subdomain labels.
	if (/(?:^|\.)[-_]|[-_]\.|_[^.]*\.[^.]+$/.test(domain)) return false;
	try {
		// Check the DNS label limit after IDNA conversion.
		return new URL(`https://${domain}`).hostname
			.split(".")
			.every((part) => part.length > 0 && part.length <= 63);
	} catch {
		return false;
	}
}

/** UTF-16 ranges for links shortened by X, following twitter-text v3. */
export function* urlSpans(text: string): Generator<{ start: number; end: number }> {
	if (!text.includes(".")) return;
	// A different scan can run while this generator is suspended at yield.
	let cursor = 0;
	while (true) {
		pattern.lastIndex = cursor;
		const match = pattern.exec(text);
		if (!match) return;
		cursor = pattern.lastIndex;
		const [, protocol, explicit, bare] = match;
		const domain = explicit ?? bare;
		if (!validDomain(domain)) continue;

		// Only the trailing Latin domain of a bare link is shortened.
		const link = bare ? bare.slice(bare.lastIndexOf("_") + 1) : protocol + explicit;
		const start = cursor - link.length;
		let end = cursor;
		const rest = text.slice(end);
		const slug = protocol && domain.toLowerCase() === "t.co" ? /^\/([a-z0-9]+)/i.exec(rest) : null;
		if (slug) {
			// X limits t.co short codes to 40 alphanumeric characters.
			if (slug[1].length > 40) continue;
			end += slug[0].length;
		} else {
			const port = /^:\d+/.exec(rest)?.[0] ?? "";
			const path = rest.slice(port.length);
			if (path.startsWith("/")) end += port.length + pathLength(path);
			else if (protocol) end += port.length;
		}
		// Without a scheme, X includes the query only when there is a path.
		if (protocol || end > cursor) {
			end += query.exec(text.slice(end))?.[0].length ?? 0;
		}
		cursor = end;
		// twitter-text reserves the scheme length against its 4096-unit URL budget.
		if (end - start + (protocol ?? "https://").length <= 4096) yield { start, end };
	}
}
