import { keyName, methodName, stringValue } from "./ast.mjs";

function inlineStyle(node) {
	return !node.computed && methodName(node) === "style";
}

function fixed(node) {
	if (node?.type === "Literal" && typeof node.value !== "string") return node.raw !== "null";
	return !!stringValue(node)?.trim();
}

export function noStaticStyles(context) {
	function report(node, property) {
		context.report({
			node,
			message: `Avoid setting styles directly via \`${property}\`. Use CSS classes for better theming and maintainability. Use the \`setCssProps\` function if the CSS properties need to change dynamically.`,
		});
	}
	return {
		AssignmentExpression(node) {
			const { left, right } = node;
			if (left.type !== "MemberExpression" || !inlineStyle(left.object) || !fixed(right)) return;
			const key = left.computed ? stringValue(left.property) : left.property.name;
			if (key === undefined)
				report(node, `element.style[${context.sourceCode.getText(left.property)}]`);
			else if (/^[A-Za-z_$][\w$]*$/.test(key)) report(node, `element.style.${key}`);
			else report(node, `element.style[${JSON.stringify(key)}]`);
		},
		CallExpression(node) {
			const method = methodName(node.callee);
			const [key, value] = node.arguments;
			if (
				method === "setProperty" &&
				inlineStyle(node.callee.object) &&
				!stringValue(key)?.startsWith("--") &&
				fixed(value)
			) {
				report(node, "element.style.setProperty");
			}
			if (method === "setAttribute" && stringValue(key) === "style" && fixed(value))
				report(node, "element.setAttribute");
			if (
				(method === "setCssProps" || method === "setCssStyles") &&
				key?.type === "ObjectExpression"
			) {
				const prop = key.properties.find(
					(p) => p.type === "Property" && keyName(p)?.startsWith("--") === false && fixed(p.value),
				);
				if (prop) report(prop, `el.${method}`);
			}
		},
	};
}
