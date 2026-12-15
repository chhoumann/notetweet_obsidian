import { binding, keyName, methodName } from "./ast.mjs";

// Follow only local class definitions and imports from Obsidian. A component
// can detach its own leaves while the plugin itself remains loaded.
function isPlugin(context, klass) {
	const seen = new Set();
	while (klass?.superClass && !seen.has(klass)) {
		seen.add(klass);
		const base = klass.superClass;
		const namespace = methodName(base) === "Plugin" && !base.computed;
		const id = namespace ? base.object : base;
		if (id.type !== "Identifier") return false;
		const defs = binding(context, id)?.defs;
		if (defs?.length !== 1) return false;
		const { node, parent } = defs[0];
		if (
			parent?.type === "ImportDeclaration" &&
			parent.source.value === "obsidian" &&
			parent.importKind !== "type"
		) {
			return namespace
				? node.type === "ImportNamespaceSpecifier"
				: node.type === "ImportSpecifier" &&
						(node.imported.name ?? node.imported.value) === "Plugin";
		}
		if (namespace) return false;
		if (node.type === "ClassDeclaration") klass = node;
		else if (node.type === "VariableDeclarator" && node.init?.type === "ClassExpression")
			klass = node.init;
		else return false;
	}
	return false;
}

export function detachLeaves(context) {
	return {
		MethodDefinition(node) {
			if (keyName(node) !== "onunload" || !isPlugin(context, node.parent.parent)) return;
			for (const statement of node.value.body?.body ?? []) {
				const call = statement.expression;
				if (
					statement.type === "ExpressionStatement" &&
					call.type === "CallExpression" &&
					methodName(call.callee) === "detachLeavesOfType"
				) {
					context.report({
						node,
						message:
							"Don't detach leaves in onunload, as that will reset the leaf to it's default location when the plugin is loaded, even if the user has moved it to a different location.",
					});
				}
			}
		},
	};
}

function isTab(node) {
	return node.superClass?.type === "Identifier" && node.superClass.name === "PluginSettingTab";
}

// Arrows inherit the tab's this. Ordinary callbacks and static members do not.
function tabThis(node) {
	if (node?.type !== "ThisExpression") return false;
	for (let child = node; child.parent; child = child.parent) {
		const parent = child.parent;
		switch (parent.type) {
			case "FunctionExpression": {
				const method = parent.parent;
				return (
					method.type === "MethodDefinition" &&
					method.value === parent &&
					!method.static &&
					isTab(method.parent.parent)
				);
			}
			case "PropertyDefinition":
				return parent.value === child && !parent.static && isTab(parent.parent.parent);
			case "FunctionDeclaration":
			case "StaticBlock":
			case "ClassBody":
				return false;
		}
	}
	return false;
}

function tabContainer(node) {
	return (
		node?.type === "MemberExpression" &&
		!node.computed &&
		!node.optional &&
		methodName(node) === "containerEl" &&
		tabThis(node.object)
	);
}

function isContainer(context, node) {
	while (node.type === "TSNonNullExpression") node = node.expression;
	if (tabContainer(node)) return true;
	if (node.type !== "Identifier") return false;
	const variable = binding(context, node);
	if (variable?.defs.length !== 1 || variable.references.some((ref) => ref.isWrite() && !ref.init))
		return false;
	const { type, name, node: declaration } = variable.defs[0];
	if (type === "Parameter") return node.name === "containerEl" && name.parent.type !== "Property";
	if (type !== "Variable") return false;
	if (declaration.id === name) return tabContainer(declaration.init);
	const property = name.parent;
	return (
		declaration.id.type === "ObjectPattern" &&
		property.type === "Property" &&
		property.parent === declaration.id &&
		property.value === name &&
		!property.computed &&
		keyName(property) === "containerEl" &&
		tabThis(declaration.init)
	);
}

export function noManualHeadings(context) {
	return {
		CallExpression(node) {
			const tag = node.arguments[0];
			if (
				methodName(node.callee) !== "createEl" ||
				tag?.type !== "Literal" ||
				!/^h[1-6]$/.test(tag.value)
			)
				return;
			for (let current = node.parent; current; current = current.parent) {
				if (current.type !== "ClassDeclaration" && current.type !== "ClassExpression") continue;
				if (isTab(current) && isContainer(context, node.callee.object)) {
					context.report({
						node,
						message:
							"For a consistent UI use `new Setting(containerEl).setName(...).setHeading()` instead of creating HTML heading elements directly.",
					});
				}
				return;
			}
		},
	};
}
