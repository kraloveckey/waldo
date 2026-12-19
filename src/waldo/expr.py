"""Safe boolean expressions for rules.yaml.

Rules are written as small Python-like expressions, for example
``matched and cvss >= cvss_high and exposure == 'internet'``.

They are parsed with :mod:`ast` and evaluated by walking a whitelist of node types.
``eval`` is never used: no calls, no subscripts, no attribute access except on
known namespaces (``release.type``), no comprehensions, no lambdas.
"""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

_COMPARE: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}

_ALLOWED_NODES: tuple[type[ast.AST], ...] = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.Compare,
    ast.Name,
    ast.Attribute,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Load,
    *_COMPARE.keys(),
)

MAX_EXPR_LENGTH = 500

# YAML-style literals are accepted in addition to Python's True / False / None.
LITERALS: dict[str, bool | None] = {"true": True, "false": False, "null": None, "none": None}


class ExprError(ValueError):
    """Raised for expressions that cannot be parsed or use forbidden constructs."""


@dataclass(frozen=True)
class Expr:
    source: str
    tree: ast.Expression
    names: frozenset[str] = field(default_factory=frozenset)

    def evaluate(self, context: Mapping[str, Any]) -> bool:
        return bool(_eval(self.tree.body, context))


def _dotted(node: ast.Attribute) -> str:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        raise ExprError("attribute access is only allowed on plain names, e.g. release.type")
    parts.append(cur.id)
    return ".".join(reversed(parts))


def compile_expr(source: str, allowed_names: frozenset[str] | None = None) -> Expr:
    """Parse and check an expression. ``allowed_names`` limits names and dotted paths."""
    if len(source) > MAX_EXPR_LENGTH:
        raise ExprError(f"expression longer than {MAX_EXPR_LENGTH} characters")
    try:
        tree = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise ExprError(f"syntax error: {exc.msg}") from None

    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            raise ExprError(f"forbidden construct: {type(node).__name__}")
        if isinstance(node, ast.Attribute):
            names.add(_dotted(node))
        elif isinstance(node, ast.Name) and node.id not in LITERALS:
            names.add(node.id)
        elif isinstance(node, ast.Constant) and not isinstance(
            node.value, str | int | float | bool | type(None)
        ):
            raise ExprError(f"forbidden constant type: {type(node.value).__name__}")

    # Names that only appear as the root of a dotted path are fine.
    roots = {n.split(".")[0] for n in names if "." in n}
    checked = {n for n in names if not (n in roots and "." not in n)}
    if allowed_names is not None:
        unknown = sorted(n for n in checked if n not in allowed_names)
        if unknown:
            raise ExprError(f"unknown name(s): {', '.join(unknown)}")
    return Expr(source=source, tree=tree, names=frozenset(checked))


def _lookup(name: str, context: Mapping[str, Any]) -> Any:
    if name in context:
        return context[name]
    raise ExprError(f"name not in context: {name}")


def _eval(node: ast.expr, ctx: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in LITERALS:
            return LITERALS[node.id]
        return _lookup(node.id, ctx)
    if isinstance(node, ast.Attribute):
        return _lookup(_dotted(node), ctx)
    if isinstance(node, ast.List | ast.Tuple):
        return [_eval(e, ctx) for e in node.elts]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _eval(node.operand, ctx)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(_eval(v, ctx) for v in node.values)
        return any(_eval(v, ctx) for v in node.values)
    if isinstance(node, ast.Compare):
        left = _eval(node.left, ctx)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _eval(comparator, ctx)
            # None only compares with is / is not / == / !=
            if (left is None or right is None) and not isinstance(
                op, ast.Is | ast.IsNot | ast.Eq | ast.NotEq
            ):
                return False
            if not _COMPARE[type(op)](left, right):
                return False
            left = right
        return True
    raise ExprError(f"cannot evaluate {type(node).__name__}")
