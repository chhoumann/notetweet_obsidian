import { binding, methodName, stringValue } from "./ast.mjs";
import { isGlobalUse } from "./globals.mjs";

const casts = ["TSAsExpression", "TSNonNullExpression", "TSSatisfiesExpression", "TSTypeAssertion"];
const elements = ["body", "head", "documentElement"];

function unwrap(node) {
	while (node?.type === "TSAsExpression" || node?.type === "TSNonNullExpression")
		node = node.expression;
	return node;
}

function globalIdentifier(context, node, names) {
	if (node?.type !== "Identifier" || !names.includes(node.name)) return false;
	for (let scope = context.sourceCode.getScope(node); scope; scope = scope.upper) {
		const variable = scope.set.get(node.name);
		if (variable?.defs.length && variable.isValueVariable !== false) return false;
	}
	return true;
}

function active(context, node) {
	while (node && (casts.includes(node.type) || node.type === "ChainExpression"))
		node = node.expression;
	if (
		node?.type === "MemberExpression" &&
		!node.computed &&
		methodName(node) === "activeDocument"
	) {
		return globalIdentifier(context, unwrap(node.object), ["window", "globalThis", "self"]);
	}
	return globalIdentifier(context, node, ["activeDocument"]);
}

// The main document can be an explicit fallback or one of several targets.
function handlesPopouts(context, value) {
	const parent = value.parent;
	if (parent.type === "ConditionalExpression" && parent.test !== value) {
		return active(context, parent.consequent === value ? parent.alternate : parent.consequent);
	}
	if (
		parent.type === "LogicalExpression" &&
		parent.right === value &&
		["??", "||"].includes(parent.operator)
	)
		return active(context, parent.left);
	if (parent.type !== "ArrayExpression") return false;
	return parent.elements.some((item) => {
		if (!item || item === value) return false;
		if (item.type === "SpreadElement" || active(context, item)) return true;
		let other = unwrap(item);
		if (other.type === "ChainExpression") other = other.expression;
		return (
			!other.computed &&
			["doc", "document", "ownerDocument", "activeDocument"].includes(methodName(other))
		);
	});
}

function listener(context, fn, allowRemoval) {
	const call = fn.parent;
	if (call.type !== "CallExpression" || !call.arguments.includes(fn)) return false;
	const { callee } = call;
	if (callee.computed) return false;
	const method = methodName(callee);
	let target;
	if (method === "addEventListener" || (allowRemoval && method === "removeEventListener"))
		target = callee.object;
	if (
		method === "registerDomEvent" ||
		(callee.type === "Identifier" && callee.name === "registerDomEvent")
	)
		target = call.arguments[0];
	return globalIdentifier(context, unwrap(target), ["document", "window"]);
}

function inMainWindowListener(context, node) {
	for (let fn = node.parent; fn; fn = fn.parent) {
		if (fn.type !== "ArrowFunctionExpression" && fn.type !== "FunctionExpression") continue;
		if (listener(context, fn, false)) return true;
		// A named callback must be used exclusively for main-window events.
		const declaration = fn.parent;
		if (
			declaration.type !== "VariableDeclarator" ||
			declaration.init !== fn ||
			declaration.id.type !== "Identifier"
		)
			continue;
		const uses = context.sourceCode
			.getDeclaredVariables(declaration)
			.flatMap((v) => v.references)
			.filter((ref) => !ref.init);
		if (uses.length && uses.every((ref) => listener(context, ref.identifier, true))) return true;
	}
	return false;
}

function member(node, computed = false) {
	const parent = node.parent;
	if (
		parent.type === "MemberExpression" &&
		parent.object === node &&
		(computed || (methodName(parent) && !parent.computed))
	)
		return parent;
}

function called(node) {
	return node.parent.type === "CallExpression" && node.parent.callee === node;
}

const mainClass =
	/(?:status-bar(?:-[\w-]+)?|workspace-ribbon|side-dock-[\w-]+|mod-(?:left|right)-split|mod-sidedock)/;
const onlyMainClass = new RegExp(`^${mainClass.source}$`);
const mainSelector = new RegExp(`\\.${mainClass.source}(?![\\w-])`);

function mainWindowLookup(property) {
	if (!property || !called(property)) return false;
	const selector = stringValue(property.parent.arguments[0]);
	if (selector === undefined) return false;
	switch (methodName(property)) {
		case "getElementsByClassName":
			return selector.split(/\s+/).some((name) => onlyMainClass.test(name));
		case "querySelector":
		case "querySelectorAll":
		case "find":
		case "findAll":
			return (
				!selector.includes(":not(") && selector.split(",").every((part) => mainSelector.test(part))
			);
		default:
			return false;
	}
}

const additions = new Map([
	["appendChild", 0],
	["append", 0],
	["prepend", 0],
	["insertBefore", 0],
	["insertAdjacentElement", 1],
]);
const mutations = new Set([
	...additions.keys(),
	"addClass",
	"addClasses",
	"removeClass",
	"removeClasses",
	"toggleClass",
	"setAttribute",
	"removeAttribute",
	"toggleAttribute",
	"setAttr",
	"setCssProps",
	"setCssStyles",
	"removeChild",
	"replaceChild",
	"replaceChildren",
	"insertAdjacentHTML",
	"insertAdjacentText",
]);

// A temporary node such as a download link belongs in the focused window.
// Persistent changes to a window's body instead need to reach every window.
function transient(context, property) {
	const method = methodName(property);
	const index = method === "contains" || method === "removeChild" ? 0 : additions.get(method);
	if (index === undefined) return;
	const arg = property.parent.arguments[index];
	if (arg?.type !== "Identifier") return false;
	let added = false;
	let removed = false;
	for (const { identifier: id } of binding(context, arg)?.references ?? []) {
		const access = member(id);
		if (access && called(access) && ["remove", "detach"].includes(methodName(access)))
			removed = true;
		const call = id.parent;
		if (call.type !== "CallExpression" || call.callee.computed) continue;
		const name = methodName(call.callee);
		if (additions.has(name) && call.arguments[additions.get(name)] === id) added = true;
		if (name === "removeChild" && call.arguments[0] === id) removed = true;
	}
	return added && removed;
}

function written(node) {
	const parent = node.parent;
	return (
		(parent.left === node && parent.type === "AssignmentExpression") ||
		parent.type === "UpdateExpression" ||
		(parent.type === "UnaryExpression" && parent.operator === "delete")
	);
}

function mutates(element, property) {
	const name = methodName(property);
	if (called(property))
		return (
			mutations.has(name) ||
			(element === "head" && ["createEl", "createDiv", "createSpan", "createSvg"].includes(name))
		);
	if (written(property)) return true;
	const last = member(property, true);
	if (!last) return false;
	if (name === "dataset" || name === "style") {
		if (written(last)) return true;
		return (
			name === "style" &&
			called(last) &&
			!last.computed &&
			["setProperty", "removeProperty"].includes(methodName(last))
		);
	}
	return (
		name === "classList" &&
		called(last) &&
		!last.computed &&
		["add", "remove", "toggle", "replace"].includes(methodName(last))
	);
}

export function preferActiveDoc(context) {
	return {
		Identifier(node) {
			if (
				node.name !== "document" ||
				node.parent.label === node ||
				(node.parent.type === "TSEnumMember" && node.parent.id === node)
			)
				return;
			if (!isGlobalUse(context, node) || inMainWindowListener(context, node)) return;
			let value = node;
			while (casts.includes(value.parent.type)) value = value.parent;
			if (handlesPopouts(context, value)) return;
			const access = member(value);
			const element = access && methodName(access);
			const onElement = elements.includes(element);
			const property = onElement ? member(access) : access;
			if (mainWindowLookup(property)) return;
			let message = "Use 'activeDocument' instead of 'document' for popout window compatibility.";
			if (onElement && property) {
				if (element === "body" && called(property) && transient(context, property)) {
					message =
						"Use 'activeDocument.body' instead of 'document.body', so the element is put in the window that has focus, for popout window compatibility.";
				} else if (mutates(element, property)) {
					message = `'document.${element}' is the main window's, so this change does not reach popout windows. Make it, and undo it, in each window's document, for example from \`workspace.on("window-open")\`.`;
				}
			}
			context.report({ node, message });
		},
	};
}
