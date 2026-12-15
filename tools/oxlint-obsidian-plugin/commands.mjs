import { readFileSync } from "node:fs";
import { methodName } from "./ast.mjs";

const manifest = JSON.parse(readFileSync("manifest.json", "utf8").replace(/^\uFEFF/, ""));

function labelPattern(name) {
	if (typeof name !== "string" || !name.trim()) return;
	const phrase = name.trim().split(/\s+/u).map(RegExp.escape).join("\\s+");
	const word = String.raw`[\p{L}\p{N}\p{M}]`;
	return new RegExp(`(?<!${word})${phrase}(?!${word})`, "giu");
}

export const commandName = {
	meta: {
		schema: [
			{
				type: "object",
				properties: { pluginName: { type: "string" } },
				additionalProperties: false,
			},
		],
	},
	createOnce(context) {
		let pattern;
		return {
			before() {
				pattern = labelPattern(context.options[0]?.pluginName ?? manifest.name);
				return !!pattern;
			},
			CallExpression({ callee, arguments: [command] }) {
				if (methodName(callee) !== "addCommand" || command?.type !== "ObjectExpression") return;
				for (const prop of command.properties) {
					if (
						prop.type !== "Property" ||
						prop.value.type !== "Literal" ||
						typeof prop.value.value !== "string"
					)
						continue;
					const key = prop.key;
					if (
						!(key.type === "Literal" ? key.value === "name" : !prop.computed && key.name === "name")
					)
						continue;
					const name = prop.value.value;
					const [first, second] = name.matchAll(pattern);
					if (!first) continue;
					// A leading word in a sentence ("Zoom in") is not a label.
					if (!second && first.index === 0 && /^\s+\p{Ll}/u.test(name.slice(first[0].length)))
						continue;
					context.report({
						node: prop,
						message:
							"The command name should not include the plugin name, the plugin name is already shown next to the command name in the UI.",
					});
				}
			},
		};
	},
};
