export function binding(context, id) {
	for (let scope = context.sourceCode.getScope(id); scope; scope = scope.upper) {
		const variable = scope.set.get(id.name);
		if (variable) return variable;
	}
}

export function stringValue(node) {
	if (node?.type === "Literal" && typeof node.value === "string") return node.value;
	if (node?.type === "TemplateLiteral" && !node.expressions.length)
		return node.quasis[0].value.cooked;
}

export function keyName(node) {
	return !node.computed && node.key.type === "Identifier" ? node.key.name : stringValue(node.key);
}

export function methodName(callee) {
	if (callee.type === "MemberExpression" && callee.property.type === "Identifier")
		return callee.property.name;
}
