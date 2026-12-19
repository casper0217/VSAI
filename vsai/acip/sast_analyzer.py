from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from vsai.acip.schemas import ExecutionMode, Observation


def _is_dynamic_expr(node: ast.AST) -> bool:
    """상수 문자열이 아닌 동적 표현식(f-string, 문자열 결합, 변수 등)인지 판정."""
    return not isinstance(node, ast.Constant)


def _is_unsafe_sql_expr(node: ast.AST) -> bool:
    """f-string, +, %, .format()을 사용한 동적 SQL 문자열 구성 여부 판정."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _fixed_sql_fragments(scope: ast.AST, query: ast.Name) -> bool:
    """Prove a local string is assembled solely from literals. Unknown uses fail closed.

    A separate bind argument alone cannot prove the SQL text is fixed. Only
    accept local literal lists that never escape or receive computed values.
    """
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    nodes = list(ast.walk(scope))
    # Do not infer through other scopes or implicit bindings.
    if any(n is not scope and isinstance(n, (
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.Global,
        ast.Nonlocal, ast.Match, ast.Import, ast.ImportFrom, ast.ExceptHandler,
    )) for n in nodes):
        return False

    if any(isinstance(n, ast.Name) and n.id in {"locals", "vars", "exec", "eval"} for n in nodes):
        return False

    def literal(expr: ast.AST) -> bool:
        return isinstance(expr, ast.Constant) and isinstance(expr.value, str)

    def initial(name: str) -> tuple[ast.Name, ast.expr] | None:
        if any(isinstance(n, ast.arg) and n.arg == name for n in nodes):
            return None
        for stmt in scope.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                target = stmt.target
            else:
                continue
            if isinstance(target, ast.Name) and target.id == name and stmt.lineno < query.lineno:
                return target, stmt.value
        return None

    def fixed_list(arg: ast.Name) -> bool:
        init = initial(arg.id)
        if not init or not isinstance(init[1], ast.List) or not all(map(literal, init[1].elts)):
            return False
        allowed = {init[0], arg}
        for n in nodes:
            if isinstance(n, ast.If) and isinstance(n.test, ast.Name):
                allowed.add(n.test)
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "append" and isinstance(n.func.value, ast.Name)
                    and len(n.args) == 1 and literal(n.args[0]) and not n.keywords):
                allowed.add(n.func.value)
        return all(n in allowed for n in nodes if isinstance(n, ast.Name) and n.id == arg.id)

    def fixed_text(expr: ast.expr) -> bool:
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return fixed_text(expr.left) and fixed_text(expr.right)
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "join" and literal(expr.func.value)
                and len(expr.args) == 1 and isinstance(expr.args[0], ast.Name) and not expr.keywords):
            return fixed_list(expr.args[0])
        return literal(expr)

    init = initial(query.id)
    if not init or not literal(init[1]):
        return False
    allowed = {init[0], query}
    for n in nodes:
        if (isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)
                and n.target.id == query.id and isinstance(n.op, ast.Add) and fixed_text(n.value)):
            allowed.add(n.target)
    return all(n in allowed for n in nodes if isinstance(n, ast.Name) and n.id == query.id)


def _expr_references_any(node: ast.AST, names: set[str]) -> bool:
    """표현식 내부에 오염된 변수명이 참조되는지 검사."""
    return any(isinstance(sub, ast.Name) and sub.id in names for sub in ast.walk(node))


def _collect_tainted_vars(scope: ast.AST) -> tuple[set[str], set[str]]:
    """함수 내 오염 추적(Intra-procedural Taint Tracking).

    반환:
      - dynamic_vars: 함수 인자 등 외부 입력에서 파생된 변수 집합
      - unsafe_sql_vars: f-string/문자열 결합/format으로 동적 구성된 문자열 변수 집합
    """
    ignore_params = {"self", "cls", "cursor", "conn", "db", "session", "request"}
    dynamic_vars: set[str] = set()
    unsafe_sql_vars: set[str] = set()

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for arg in scope.args.args + scope.args.kwonlyargs:
            if arg.arg not in ignore_params:
                dynamic_vars.add(arg.arg)

    # 최대 3홉 변수 대입 전파 (Assign / AnnAssign / AugAssign)
    for _ in range(3):
        changed = False
        for node in ast.walk(scope):
            targets: list[ast.AST] = []
            value: ast.AST | None = None
            is_aug = False
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets = [node.target]
                value = node.value
            elif isinstance(node, ast.AugAssign):
                targets = [node.target]
                value = node.value
                is_aug = True
            if value is None:
                continue

            for tgt in targets:
                if not isinstance(tgt, ast.Name):
                    continue
                name = tgt.id
                if _is_dynamic_expr(value) and (
                    _expr_references_any(value, dynamic_vars) or isinstance(value, ast.JoinedStr)
                ):
                    if name not in dynamic_vars:
                        dynamic_vars.add(name)
                        changed = True
                if (
                    is_aug
                    or _is_unsafe_sql_expr(value)
                    or _expr_references_any(value, unsafe_sql_vars)
                ):
                    if name not in unsafe_sql_vars:
                        unsafe_sql_vars.add(name)
                        changed = True
        if not changed:
            break

    return dynamic_vars, unsafe_sql_vars


def _extract_route_path(scope: ast.AST) -> str | None:
    """Flask/FastAPI 라우트 데코레이터(@app.route, @router.get 등)에서 경로 문자열 추출."""
    if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    route_methods = {"route", "get", "post", "put", "delete", "patch"}
    for dec in scope.decorator_list:
        if (
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr.lower() in route_methods
            and dec.args
            and isinstance(dec.args[0], ast.Constant)
            and isinstance(dec.args[0].value, str)
        ):
            return dec.args[0].value
    return None


def _func_contains_call(func_node: ast.AST, names: set[str]) -> bool:
    """동일 함수 스코프 내에 특정 방어 검증 호출(예: resolve, is_relative_to, validate_url)이 존재하는지 검사."""
    for sub in ast.walk(func_node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id in names:
                return True
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in names:
                return True
    return False


def _make_obs(
    source_id: str,
    asset_id: str,
    line: int,
    payload: dict[str, Any],
) -> Observation:
    payload_with_line = {"line": line, **payload}
    artifact_hash = hashlib.sha256(
        json.dumps(payload_with_line, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return Observation(
        id=f"ast-{artifact_hash[:10]}",
        source_id=source_id,
        artifact_hash=artifact_hash,
        environment=ExecutionMode.OFFLINE_MOCK,
        asset_id=asset_id,
        artifact_type="static_code",
        payload=payload_with_line,
    )


def analyze_python_source(
    source_code: str,
    source_id: str = "inline.py",
    asset_id: str = "local_python_app",
) -> list[Observation]:
    """수동 boolean 힌트 없이 원시 Python 소스코드를 AST로 파싱해 ACIP Observation을 추출."""
    tree = ast.parse(source_code)
    lines = source_code.splitlines()
    observations: list[Observation] = []

    def snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()
        return ""

    # 함수 단위 스코프별로 방어 검증 호출 존재 여부를 함께 추적
    func_nodes: list[ast.AST] = [
        n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    scopes: list[ast.AST] = func_nodes if func_nodes else [tree]

    seen_lines: set[tuple[int, str]] = set()
    for scope in scopes:
        has_path_guard = _func_contains_call(scope, {"is_relative_to", "commonpath", "resolve"})
        has_url_guard = _func_contains_call(
            scope, {"validate_url", "is_allowed_host", "check_allowlist"}
        )
        dynamic_vars, unsafe_sql_vars = _collect_tainted_vars(scope)
        route_path = _extract_route_path(scope)

        def with_route(data: dict[str, Any]) -> dict[str, Any]:
            if route_path:
                return {**data, "route_path": route_path}
            return data

        for node in ast.walk(scope):
            if not isinstance(node, ast.Call):
                continue
            lineno = getattr(node, "lineno", 1)

            # 1. CWE-89 (SQLi): *.execute(...) — 직접 결합 + 함수 내 오염 변수 전파 추적
            if isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
                if (lineno, "cwe89") in seen_lines:
                    continue
                seen_lines.add((lineno, "cwe89"))
                first_arg = node.args[0]
                is_unsafe = _is_unsafe_sql_expr(first_arg) or (
                    isinstance(first_arg, ast.Name) and first_arg.id in unsafe_sql_vars
                    and not (len(node.args) == 2 and _fixed_sql_fragments(scope, first_arg))
                )
                observations.append(
                    _make_obs(
                        source_id,
                        asset_id,
                        lineno,
                        with_route(
                            {
                                "sql_query_pattern": snippet(lineno),
                                "parameterized": not is_unsafe,
                            }
                        ),
                    )
                )

            # 2. CWE-1336 (SSTI): render_template_string(...) / Template(...) vs render_template(...)
            func_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if func_name in ("render_template_string", "Template") and node.args:
                if (lineno, "cwe1336") in seen_lines:
                    continue
                seen_lines.add((lineno, "cwe1336"))
                observations.append(
                    _make_obs(
                        source_id,
                        asset_id,
                        lineno,
                        with_route(
                            {
                                "server_template_compile": snippet(lineno),
                                "static_template_only": not _is_dynamic_expr(node.args[0]),
                            }
                        ),
                    )
                )
            elif func_name == "render_template" and node.args:
                if (lineno, "cwe1336") in seen_lines:
                    continue
                seen_lines.add((lineno, "cwe1336"))
                observations.append(
                    _make_obs(
                        source_id,
                        asset_id,
                        lineno,
                        with_route(
                            {
                                "server_template_compile": snippet(lineno),
                                "static_template_only": not _is_dynamic_expr(node.args[0]),
                            }
                        ),
                    )
                )

            # 3. CWE-918 (SSRF): requests.get/post(...) 또는 httpx.get/post(...)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get", "post", "request")
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("requests", "httpx")
                and node.args
            ):
                if (lineno, "cwe918") in seen_lines:
                    continue
                seen_lines.add((lineno, "cwe918"))
                url_dynamic = _is_dynamic_expr(node.args[0])
                observations.append(
                    _make_obs(
                        source_id,
                        asset_id,
                        lineno,
                        with_route(
                            {
                                "outbound_fetch_pattern": snippet(lineno),
                                "host_allowlist_enforced": (not url_dynamic) or has_url_guard,
                            }
                        ),
                    )
                )

            # 4. CWE-22 (Path Traversal): open(...) / send_file(...)
            if func_name in ("open", "send_file") and node.args:
                if (lineno, "cwe22") in seen_lines:
                    continue
                seen_lines.add((lineno, "cwe22"))
                path_dynamic = _is_dynamic_expr(node.args[0])
                observations.append(
                    _make_obs(
                        source_id,
                        asset_id,
                        lineno,
                        with_route(
                            {
                                "file_path_pattern": snippet(lineno),
                                "canonical_base_dir_check": (not path_dynamic) or has_path_guard,
                            }
                        ),
                    )
                )

            # 5. CWE-78 (OS Command Injection): os.system / os.popen / subprocess(..., shell=True)
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "os"
                and node.func.attr in ("system", "popen")
                and node.args
            ):
                if (lineno, "cwe78") not in seen_lines:
                    seen_lines.add((lineno, "cwe78"))
                    cmd_dynamic = _is_dynamic_expr(node.args[0]) or _expr_references_any(
                        node.args[0], dynamic_vars | unsafe_sql_vars
                    )
                    observations.append(
                        _make_obs(
                            source_id,
                            asset_id,
                            lineno,
                            with_route(
                                {
                                    "command_exec_pattern": snippet(lineno),
                                    "safe_argv_no_shell": not cmd_dynamic,
                                }
                            ),
                        )
                    )
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
                and node.func.attr in ("run", "Popen", "call", "check_output", "check_call")
                and node.args
            ):
                if (lineno, "cwe78") not in seen_lines:
                    seen_lines.add((lineno, "cwe78"))
                    shell_true = any(
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    )
                    cmd_dynamic = _is_dynamic_expr(node.args[0]) or _expr_references_any(
                        node.args[0], dynamic_vars | unsafe_sql_vars
                    )
                    observations.append(
                        _make_obs(
                            source_id,
                            asset_id,
                            lineno,
                            with_route(
                                {
                                    "command_exec_pattern": snippet(lineno),
                                    "safe_argv_no_shell": not (shell_true and cmd_dynamic),
                                }
                            ),
                        )
                    )

            # 6. CWE-502 (Insecure Deserialization): pickle.loads/load, yaml.load(SafeLoader 누락)
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "pickle"
                and node.func.attr in ("loads", "load")
                and node.args
            ):
                if (lineno, "cwe502") not in seen_lines:
                    seen_lines.add((lineno, "cwe502"))
                    observations.append(
                        _make_obs(
                            source_id,
                            asset_id,
                            lineno,
                            with_route(
                                {
                                    "deserialization_pattern": snippet(lineno),
                                    "safe_deserializer": False,
                                }
                            ),
                        )
                    )
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "yaml"
                and node.func.attr == "load"
                and node.args
            ):
                if (lineno, "cwe502") not in seen_lines:
                    seen_lines.add((lineno, "cwe502"))
                    has_safe_loader = any(
                        kw.arg == "Loader"
                        and (
                            (isinstance(kw.value, ast.Name) and kw.value.id in ("SafeLoader", "CSafeLoader"))
                            or (
                                isinstance(kw.value, ast.Attribute)
                                and kw.value.attr in ("SafeLoader", "CSafeLoader")
                            )
                        )
                        for kw in node.keywords
                    )
                    observations.append(
                        _make_obs(
                            source_id,
                            asset_id,
                            lineno,
                            with_route(
                                {
                                    "deserialization_pattern": snippet(lineno),
                                    "safe_deserializer": has_safe_loader,
                                }
                            ),
                        )
                    )

    return observations


def load_sarif_report(sarif_path: str | Path) -> list[Observation]:
    """업계 표준 SARIF 2.1.0 출력(Semgrep, CodeQL, Bandit)을 ACIP Observation으로 변환."""
    raw = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
    observations: list[Observation] = []

    for run in raw.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", "sarif_tool")
        for idx, res in enumerate(run.get("results", [])):
            rule_id = str(res.get("ruleId", "UNKNOWN_RULE"))
            message = str(res.get("message", {}).get("text", ""))
            loc_uri = "unknown"
            start_line = 1
            locations = res.get("locations") or []
            if locations:
                phys = locations[0].get("physicalLocation", {})
                loc_uri = str(phys.get("artifactLocation", {}).get("uri", "unknown"))
                start_line = int(phys.get("region", {}).get("startLine", 1))

            payload = {
                "sarif_tool": tool_name,
                "rule_id": rule_id,
                "message": message,
                "line": start_line,
                "hint_cwe": rule_id,
            }
            artifact_hash = hashlib.sha256(
                json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            observations.append(
                Observation(
                    id=f"sarif-{idx}-{artifact_hash[:8]}",
                    source_id=f"{loc_uri}:{start_line}",
                    artifact_hash=artifact_hash,
                    environment=ExecutionMode.OFFLINE_MOCK,
                    asset_id=loc_uri,
                    artifact_type="static_code",
                    payload=payload,
                )
            )
    return observations
