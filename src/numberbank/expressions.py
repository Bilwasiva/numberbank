"""Deterministic Derived-Metric Expression Engine (Closing Section 6.2 of arXiv:2612.08443v1).

Eliminates unverified "mental arithmetic" in prose (e.g., "a 1.50x speedup",
"+6.42% accuracy uplift", "total = 404 numerals") by registering explicit,
safely AST-evaluated algebraic formulas over existing ledger keys.

Security: Uses Python's `ast.parse(..., mode='eval')` with a strict pure-math
whitelist — NEVER calls `eval()` or permits attribute access / imports.

Supported syntax:
  - Ledger key references: `key("metrics/ours/acc")` or backtick `` `metrics/ours/acc` ``
  - Arithmetic operators: `+`, `-`, `*`, `/`
  - Functions: `abs(x)`, `min(...)`, `max(...)`, `round_even(x, d)`,
               `sum_prefix("corpus/", "_numerals")`,
               `mean_prefix("corpus/", "_numerals")`,
               `count_prefix("corpus/", "_numerals")`
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Dict, List, Set, Tuple

from numberbank.matcher import round_half_to_even

if TYPE_CHECKING:
    from numberbank.ledger import Ledger, Provenance

_BACKTICK_KEY_RE = re.compile(r"`([^`]+)`")


class DerivedExpressionError(ValueError):
    """Raised when a derived expression is syntactically invalid or unsafe."""


@dataclass(frozen=True)
class DerivedEvaluation:
    """Deterministic result of evaluating a derived algebraic formula over a Ledger."""

    formula: str
    value: Decimal
    depends_on: Tuple[str, ...]
    provenance: "Provenance"


def _rewrite_backticks(expr: str) -> str:
    """Convert `` `ns/key` `` shorthand into `key("ns/key")` before AST parsing."""
    def _sub(m: re.Match) -> str:
        k = m.group(1).replace("\\", "\\\\").replace('"', '\\"')
        return f'key("{k}")'
    return _BACKTICK_KEY_RE.sub(_sub, expr)


def _merge_provenances(provs: List["Provenance"]) -> "Provenance":
    from numberbank.ledger import Provenance

    if not provs:
        return Provenance.SYNTH_GT
    # Strictly conservative provenance inheritance:
    # SIMULATED dominates SYNTH_GT dominates REAL_DATA.
    if Provenance.SIMULATED in provs:
        return Provenance.SIMULATED
    if Provenance.SYNTH_GT in provs:
        return Provenance.SYNTH_GT
    return Provenance.REAL_DATA


def evaluate_derived_expression(expr: str, ledger: "Ledger") -> DerivedEvaluation:
    """Safely evaluate a pure-math derived expression over `ledger` using `Decimal`."""
    from numberbank.ledger import Provenance

    if not isinstance(expr, str) or not expr.strip():
        raise DerivedExpressionError("Derived expression must be a non-empty string.")

    rewritten = _rewrite_backticks(expr.strip())
    try:
        tree = ast.parse(rewritten, mode="eval")
    except SyntaxError as exc:
        raise DerivedExpressionError(f"Invalid derived expression syntax {expr!r}: {exc}") from exc

    used_keys: Set[str] = set()
    used_provs: List[Provenance] = []

    def _matching_entries(prefix: str, suffix: str = "") -> List[Tuple[str, Decimal]]:
        matched: List[Tuple[str, Decimal]] = []
        for entry in ledger.numeric_entries():
            if entry.key.startswith(prefix) and entry.key.endswith(suffix):
                used_keys.add(entry.key)
                used_provs.append(entry.provenance)
                matched.append((entry.key, Decimal(str(entry.value))))
        if not matched:
            raise DerivedExpressionError(
                f"No numeric ledger keys match prefix={prefix!r}, suffix={suffix!r}."
            )
        return matched

    def _eval_node(node: ast.AST) -> Decimal:
        if isinstance(node, ast.Expression):
            return _eval_node(node.body)

        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                raise DerivedExpressionError("Boolean literals are not allowed in arithmetic expressions.")
            if isinstance(node.value, (int, float)):
                return Decimal(str(node.value))
            raise DerivedExpressionError(f"Unsupported constant {node.value!r} in arithmetic context.")

        if isinstance(node, ast.UnaryOp):
            operand = _eval_node(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            raise DerivedExpressionError(f"Unsupported unary operator {type(node.op).__name__}.")

        if isinstance(node, ast.BinOp):
            left = _eval_node(node.left)
            right = _eval_node(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                if right == 0:
                    raise DerivedExpressionError("Division by zero in derived expression.")
                return left / right
            raise DerivedExpressionError(f"Unsupported binary operator {type(node.op).__name__}.")

        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name):
                raise DerivedExpressionError("Only whitelisted top-level functions are allowed.")
            if node.keywords:
                raise DerivedExpressionError("Keyword arguments are not allowed in derived expressions.")
            fname = node.func.id

            if fname == "key":
                if len(node.args) != 1 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                    raise DerivedExpressionError("key(...) requires a single string literal key name.")
                k = node.args[0].value
                if k not in ledger:
                    raise DerivedExpressionError(f"Derived expression references missing ledger key {k!r}.")
                entry = ledger[k]
                if not entry.is_numeric:
                    raise DerivedExpressionError(f"Ledger key {k!r} is non-numeric ({entry.dtype.value}).")
                used_keys.add(k)
                used_provs.append(entry.provenance)
                return Decimal(str(entry.value))

            if fname in ("sum_prefix", "mean_prefix", "count_prefix"):
                if len(node.args) not in (1, 2):
                    raise DerivedExpressionError(f"{fname} takes (prefix[, suffix]) string literals.")
                str_args: List[str] = []
                for a in node.args:
                    if not isinstance(a, ast.Constant) or not isinstance(a.value, str):
                        raise DerivedExpressionError(f"{fname} arguments must be string literals.")
                    str_args.append(a.value)
                pref = str_args[0]
                suff = str_args[1] if len(str_args) == 2 else ""
                items = _matching_entries(pref, suff)
                if fname == "count_prefix":
                    return Decimal(len(items))
                total = sum((v for _, v in items), Decimal(0))
                if fname == "sum_prefix":
                    return total
                return total / Decimal(len(items))

            if fname == "abs":
                if len(node.args) != 1:
                    raise DerivedExpressionError("abs(x) takes 1 argument.")
                return abs(_eval_node(node.args[0]))

            if fname in ("min", "max"):
                if len(node.args) < 2:
                    raise DerivedExpressionError(f"{fname}(...) requires at least 2 arguments.")
                vals = [_eval_node(a) for a in node.args]
                return min(vals) if fname == "min" else max(vals)

            if fname == "round_even":
                if len(node.args) != 2:
                    raise DerivedExpressionError("round_even(x, decimals) requires 2 arguments.")
                x = _eval_node(node.args[0])
                d = int(_eval_node(node.args[1]))
                return round_half_to_even(x, d)

            raise DerivedExpressionError(f"Function {fname!r} is not whitelisted in derived expressions.")

        raise DerivedExpressionError(f"Disallowed AST node {type(node).__name__} in derived expression.")

    result = _eval_node(tree)
    return DerivedEvaluation(
        formula=expr.strip(),
        value=result,
        depends_on=tuple(sorted(used_keys)),
        provenance=_merge_provenances(used_provs),
    )


def verify_derived_entries(ledger: "Ledger") -> List[str]:
    """Re-evaluate every derived entry in `ledger` and return list of any discrepancies."""
    discrepancies: List[str] = []
    for entry in ledger.entries():
        formula = entry.metadata.get("derived_formula")
        if not formula:
            continue
        try:
            ev = evaluate_derived_expression(str(formula), ledger)
        except DerivedExpressionError as exc:
            discrepancies.append(f"{entry.key}: failed to re-evaluate formula {formula!r} ({exc})")
            continue
        expected = int(ev.value) if entry.dtype.value == "int" else float(ev.value)
        if abs(float(entry.value) - float(expected)) > 1e-9:
            discrepancies.append(
                f"{entry.key}: stored {entry.value!r} != re-evaluated {expected!r} for formula {formula!r}"
            )
    return discrepancies
