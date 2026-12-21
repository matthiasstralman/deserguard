"""deserguard guard-aware post-pass.

Semgrep's OSS taint engine cleanly models the *sink-shape* guards (G7 weights_only,
G8 safe_load, G9 restricted Unpickler, G10 non-executing format) and reachability. It
does NOT model, intra-file and without Pro interprocedural taint, the *structural* and
*heuristic* guards:

  * G1/G2 content-type / role gate: control-flow reject-before-sink, keyed on a
                                    variable other than the tainted body;
  * G3/G4 allowlist + subclass gate: typically a cross-function helper;
  * G6   transport isolation: a module-level reachability FACT, not a sanitiser.

This module is deserguard's layer on top of Semgrep: it re-reads each flagged file with
the `ast` module and decides, per finding, whether a real guard neutralises it
(suppress), whether a lookalike guard does NOT (keep, the bypassable cases), or whether
only a reachability heuristic applies (downgrade to low confidence).

It is deliberately conservative: G6 can only ever LOWER confidence, never suppress.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Optional

# Confidence levels deserguard emits (map onto Semgrep severities on output).
HIGH = "HIGH"      # a real finding -> ERROR/WARNING
LOW = "LOW"        # heuristic-only reachability doubt -> INFO notice
SUPPRESS = "SUPPRESS"  # a recognised guard neutralises the sink -> no finding


# --------------------------------------------------------------------------- #
# Helpers over the AST
# --------------------------------------------------------------------------- #
def _enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    """The innermost FunctionDef/AsyncFunctionDef whose body spans `line`."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            if start <= line <= end:
                if best is None or start >= best.lineno:
                    best = node
    return best


def _is_pickle_media_const(node: ast.AST) -> bool:
    """True if `node` names the pickle media type (a *_PICKLE* const or a str w/ +pickle)."""
    if isinstance(node, ast.Name) and "PICKLE" in node.id.upper():
        return True
    if isinstance(node, ast.Attribute) and "PICKLE" in node.attr.upper():
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return "+pickle" in node.value or "pickle" in node.value.lower()
    return False


def _eq_var_against_pickle(test: ast.AST) -> Optional[str]:
    """If `test` contains `<var> == <pickle-const>`, return the var name (else None)."""
    for cmp in ast.walk(test):
        if isinstance(cmp, ast.Compare) and len(cmp.ops) == 1 and isinstance(cmp.ops[0], ast.Eq):
            left, right = cmp.left, cmp.comparators[0]
            if isinstance(left, ast.Name) and _is_pickle_media_const(right):
                return left.id
            if isinstance(right, ast.Name) and _is_pickle_media_const(left):
                return right.id
    return None


def _branch_has_415(body: list[ast.stmt]) -> bool:
    """True if a branch returns/raises an HTTP 415 (UNSUPPORTED_MEDIA_TYPE)."""
    for n in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(n, ast.Attribute) and n.attr == "UNSUPPORTED_MEDIA_TYPE":
            return True
        if isinstance(n, ast.Constant) and n.value == 415:
            return True
    return False


# --------------------------------------------------------------------------- #
# G1/G2: content-type / role gate (same-variable requirement)
# --------------------------------------------------------------------------- #
def _well_formed_contenttype_gate(func: ast.AST, sink_line: int) -> bool:
    """A real G1/G2 gate: the SAME variable that selects the pickle serde is the one a
    415 rejection branch keys on. A parser-differential (different variable) is NOT one."""
    gate_var = None          # var compared to pickle in a 415-reject branch
    sink_guard_var = None     # var compared to pickle in the `if` enclosing the sink
    for node in ast.walk(func):
        if isinstance(node, ast.If):
            v = _eq_var_against_pickle(node.test)
            if v and _branch_has_415(node.body):
                gate_var = v
            if v:
                end = getattr(node, "end_lineno", node.lineno)
                if node.lineno <= sink_line <= end and not _branch_has_415(node.body):
                    sink_guard_var = v
    return gate_var is not None and sink_guard_var is not None and gate_var == sink_guard_var


# --------------------------------------------------------------------------- #
# G3/G4: allowlist (dotted boundary) + issubclass before instantiation
# --------------------------------------------------------------------------- #
def _module_has_dotted_boundary(tree: ast.AST) -> bool:
    """Anywhere: `X.startswith(<prefix> + ".")`, the correct boundary form (G4).
    A bare `X.startswith(prefix)` (no `+ "."`) does NOT count."""
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and node.args
        ):
            arg = node.args[0]
            if (
                isinstance(arg, ast.BinOp)
                and isinstance(arg.op, ast.Add)
                and isinstance(arg.right, ast.Constant)
                and arg.right.value == "."
            ):
                return True
            # startswith((a + ".", b + ".")) tuple form
            if isinstance(arg, ast.Tuple):
                for elt in arg.elts:
                    if (
                        isinstance(elt, ast.BinOp)
                        and isinstance(elt.op, ast.Add)
                        and isinstance(elt.right, ast.Constant)
                        and elt.right.value == "."
                    ):
                        return True
    return False


def _func_has_issubclass(func: ast.AST) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "issubclass":
            return True
    return False


# --------------------------------------------------------------------------- #
# G6: transport isolation (module-level reachability heuristic)
# --------------------------------------------------------------------------- #
def _docstring_node_ids(tree: ast.AST) -> set[int]:
    """id() of every Constant that is a module/class/function docstring, so comments
    and documentation text are not mistaken for code (e.g. a docstring saying
    'bind to 127.0.0.1, not 0.0.0.0')."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def _code_str_constants(tree: ast.AST) -> list[str]:
    """String literals that are real code, excluding docstrings."""
    skip = _docstring_node_ids(tree)
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip:
            out.append(n.value)
    return out


def _module_is_transport_isolated(tree: ast.AST, source: str) -> bool:
    code_strings = _code_str_constants(tree)
    if any("0.0.0.0" in s for s in code_strings):
        return False  # binds to all interfaces -> network-reachable, not isolated
    has_af_unix = any(
        isinstance(n, ast.Attribute) and n.attr == "AF_UNIX" for n in ast.walk(tree)
    )
    has_loopback = any(s in ("127.0.0.1", "localhost", "::1") for s in code_strings)
    return has_af_unix or has_loopback


# --------------------------------------------------------------------------- #
# yaml.load over-match: `yaml` is a ruamel YAML instance, not the PyYAML module
# --------------------------------------------------------------------------- #
def _yaml_is_shadowed_instance(tree: ast.AST) -> bool:
    """True if the name `yaml` is bound to a `YAML(...)` instance (ruamel.yaml), so a
    `yaml.load(...)` match is NOT PyYAML's module-level unsafe load. ruamel's
    `YAML(typ="safe")` is safe; the sink pattern `yaml.load(...)` wrongly matched it
    (dvc `_yaml.py`). Here we recognise that binding and suppress the false positive."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = {t.id for t in node.targets if isinstance(t, ast.Name)}
            if "yaml" in names and isinstance(node.value, ast.Call):
                f = node.value.func
                if (isinstance(f, ast.Name) and f.id == "YAML") or (
                    isinstance(f, ast.Attribute) and f.attr == "YAML"
                ):
                    return True
    return False


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    check_id: str
    path: str
    line: int


def classify(finding: Finding, source: str) -> str:
    """Return HIGH, LOW, or SUPPRESS for one Semgrep finding.

    HIGH is reserved for the taint-gated pickle class (the only class validated to be
    precise). Every other rule is reachability-blind and is demoted to LOW ('manual
    review'); recognised guards (G1/G2, G3/G4, the ruamel-yaml instance) suppress, and
    the G6 transport heuristic lowers a pickle HIGH to LOW."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return HIGH  # cannot analyse -> do not silently drop a finding

    cid = finding.check_id

    # Pickle-family deserialization findings.
    if cid.endswith("pickle-untrusted-deser"):
        func = _enclosing_function(tree, finding.line)
        if func is not None and _well_formed_contenttype_gate(func, finding.line):
            return SUPPRESS                     # G1/G2 real gate  -> h1
        if _module_is_transport_isolated(tree, source):
            return LOW                          # G6 heuristic     -> hc1
        return HIGH                             # v1, b2, b3

    # Dynamic import / unsafe reflection findings. Reachability-blind pattern rule:
    # demoted to LOW unless a real allowlist+subclass guard suppresses it.
    if cid.endswith("dynamic-import"):
        func = _enclosing_function(tree, finding.line)
        if (
            func is not None
            and _module_has_dotted_boundary(tree)
            and _func_has_issubclass(func)
        ):
            return SUPPRESS                     # G4 boundary allowlist + G3 subclass -> h2
        return LOW                              # v2, b1: reachability-blind -> manual review

    # yaml: suppress the ruamel-instance false positive; otherwise reachability-blind LOW.
    if cid.endswith("unsafe-yaml-load"):
        if _yaml_is_shadowed_instance(tree):
            return SUPPRESS
        return LOW

    # All remaining pattern rules (torch, shelve, other loaders, eval/exec) are
    # reachability-blind: HIGH is reserved for the validated taint-gated pickle class,
    # so these are reported as LOW 'manual review' notices, not HIGH.
    return LOW
