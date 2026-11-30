"""Derives the EXPECTED access matrix from the application's own declared intent (offline, no network, nothing imported or executed).

Reads `app/core/permissions.py` (ROLE_PERMISSIONS) and the router modules under `app/api/v1` with `ast`, and records, per operation, which
permission guards it (`require_permission("x")`, `require_any_permission("x","y")`, or authentication only via `current_actor`).
Usage:  python -m security_runner.dynamic.expectations <app-source-dir>  > expected_access.json
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

HTTP = {"get", "head", "options", "post", "put", "patch", "delete"}


def _eval(node, env):
    """Tiny safe evaluator for set/frozenset/dict/union expressions used in permissions.py."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.Set):
        return {_eval(e, env) for e in node.elts}
    if isinstance(node, ast.Dict):
        return {_eval(k, env): _eval(v, env) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return set(_eval(node.left, env)) | set(_eval(node.right, env))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("frozenset", "set"):
        return set(_eval(node.args[0], env)) if node.args else set()
    raise ValueError(f"unsupported expression {ast.dump(node)[:60]}")


def role_permissions(src: Path) -> dict[str, list[str]]:
    tree = ast.parse((src / "app/core/permissions.py").read_text(encoding="utf-8"))
    env: dict = {}
    for n in tree.body:
        tgt, val = None, None
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            tgt, val = n.targets[0].id, n.value
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            tgt, val = n.target.id, n.value
        if tgt:
            try:
                env[tgt] = _eval(val, env)          # any module-level constant we can evaluate safely (helper sets, the role map)
            except (ValueError, KeyError):
                pass
    return {r: sorted(p) for r, p in env["ROLE_PERMISSIONS"].items()}


def _str_args(call):
    return [a.value for a in call.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]


def _guard(dep_call):
    """Depends(<x>) -> ('any', [perms]) | ('auth', []) | None (unrecognised)."""
    if not (isinstance(dep_call, ast.Call) and getattr(dep_call.func, "id", "") == "Depends" and dep_call.args):
        return None
    a = dep_call.args[0]
    if isinstance(a, ast.Name) and a.id == "current_actor":
        return ("auth", [])
    if isinstance(a, ast.Call) and getattr(a.func, "id", "") in ("require_permission", "require_any_permission"):
        return ("any", _str_args(a))
    return None


def _join(prefix, path):
    return (prefix.rstrip("/") + "/" + path.lstrip("/")).rstrip("/") if path else prefix


def route_guards(src: Path) -> dict[str, dict]:
    """'METHOD /openapi/path' -> {"groups": [[perm,...], ...]  (AND of ORs), "auth_only": bool, "unresolved": bool, "source": "file:line"}"""
    ops: dict[str, dict] = {}
    for f in sorted((src / "app/api/v1").glob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        prefix = ""
        for n in tree.body:
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and getattr(n.value.func, "id", "") == "APIRouter":
                for kw in n.value.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                        prefix = kw.value.value
        for fn in [x for x in tree.body if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            deps = [d for d in list(fn.args.defaults) + [d for d in fn.args.kw_defaults if d is not None]]
            for dec in fn.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in HTTP):
                    continue
                for kw in dec.keywords:
                    if kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        deps += list(kw.value.elts)
                path = dec.args[0].value if dec.args and isinstance(dec.args[0], ast.Constant) else ""
                groups, auth, unresolved = [], False, False
                for d in deps:
                    g = _guard(d)
                    if g is None:
                        if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "Depends":
                            a = d.args[0] if d.args else None
                            nm = getattr(a, "id", "") or getattr(getattr(a, "func", None), "id", "")
                            if nm not in ("get_db", "get_settings", "clock", "get_file_store", "get_whatsapp_profile", "get_ai_factory", "get_ocr_port"):
                                unresolved = True
                        continue
                    if g[0] == "auth":
                        auth = True
                    else:
                        groups.append(g[1])
                key = f"{dec.func.attr.upper()} {_join(prefix, path)}"
                ops[key] = {"groups": groups, "auth_only": bool(auth and not groups), "unresolved": unresolved or not (groups or auth),
                            "source": f"{f.name}:{fn.lineno}"}
    return ops


def generate_expected_access(src: str | Path) -> dict:
    src = Path(src)
    return {"generated_from": "app/core/permissions.py + app/api/v1/*.py (ast)", "roles": role_permissions(src), "operations": route_guards(src)}


def expected_allowed(expected: dict, role: str, op_key: str):
    """True/False, or None when the app source gives no usable expectation for this operation."""
    op = expected["operations"].get(op_key)
    if not op or op["unresolved"]:
        return None
    perms = set(expected["roles"].get(role, []))
    if op["auth_only"]:
        return True
    return all(any(p in perms for p in grp) for grp in op["groups"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m security_runner.dynamic.expectations <app-source-dir>")
    print(json.dumps(generate_expected_access(sys.argv[1]), indent=1, sort_keys=True))
