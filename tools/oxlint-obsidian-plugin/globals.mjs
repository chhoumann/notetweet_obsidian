import { binding, methodName } from "./ast.mjs";

const types = new Set([
	"TSTypeAnnotation",
	"TSTypeQuery",
	"TSQualifiedName",
	"TSPropertySignature",
	"TSMethodSignature",
	"TSIndexSignature",
	"TSTypeLiteral",
	"TSInterfaceBody",
	"TSInterfaceDeclaration",
	"TSTypeAliasDeclaration",
	"TSTypeReference",
	"TSMappedType",
	"TSConditionalType",
	"TSTypeParameterDeclaration",
	"TSTypeParameterInstantiation",
]);

export function isGlobalUse(context, node) {
	const parent = node.parent;
	if (!parent.computed && (parent.property === node || parent.key === node)) return false;
	if (parent.type === "VariableDeclarator" && parent.id === node) return false;
	if (parent.type === "UnaryExpression" && parent.operator === "typeof") return false;
	for (let current = parent; current; current = current.parent) {
		if (types.has(current.type) || (current.type === "TSModuleDeclaration" && current.declare))
			return false;
	}
	return !binding(context, node)?.defs.length;
}

export function noGlobalThis(context) {
	return {
		Identifier(node) {
			if (node.name !== "globalThis" && node.name !== "global") return;
			const parent = node.parent;
			if (
				parent.type === "TSModuleDeclaration" ||
				parent.exported === node ||
				(parent.imported === node && parent.local !== node)
			)
				return;
			if (isGlobalUse(context, node))
				context.report({
					node,
					message: `Avoid using '${node.name}'. Use 'window' or 'activeWindow' for popout window compatibility.`,
				});
		},
	};
}

const timers = new Set(["setTimeout", "clearTimeout", "setInterval", "clearInterval"]);
const animationFrames = new Set(["requestAnimationFrame", "cancelAnimationFrame"]);

export function preferWindowTimers(context) {
	return {
		CallExpression({ callee }) {
			if (callee.type === "Identifier") {
				const { name } = callee;
				if (
					(timers.has(name) || animationFrames.has(name)) &&
					!binding(context, callee)?.defs.length
				) {
					context.report({
						node: callee,
						message: `Use 'window.${name}()' instead of '${name}()' for popout window compatibility.`,
					});
				}
			} else if (callee.object?.type === "Identifier" && callee.object.name === "activeWindow") {
				const name = methodName(callee);
				if (timers.has(name))
					context.report({
						node: callee,
						message: `Use 'window.${name}()' instead of 'activeWindow.${name}()'. Timer functions should use 'window'.`,
					});
			}
		},
	};
}
