"""Deny-by-default YAML policy. First matching rule wins."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from asr.canonical import canonical
from asr.models import EvaluateResponse
from asr.paths import is_inside_workspace, parse_url, path_texts, resolve_path

READ_ONLY_TOOLS = frozenset({"calculator", "read_file"})
NETWORK_TOOLS = frozenset({"http_fetch"})
CODE_TOOLS = frozenset({"run_shell", "run_python"})
AUTONOMY_LEVELS = ("L0", "L1", "L2", "L3", "L4")
REGEX_KEYS = ("path_regex", "command_regex", "code_regex")


class InvalidPolicyPattern(ValueError):
    """A rule carries a regex that does not compile. The call is denied."""

    def __init__(self, pattern: str, error: str):
        super().__init__(f"invalid regex {pattern!r}: {error}")
        self.pattern = pattern


def invalid_patterns(policy: dict[str, Any]) -> list[str]:
    """Return one message per rule regex that does not compile."""
    problems = []
    for index, rule in enumerate(policy.get("rules", [])):
        when = rule.get("when") if isinstance(rule, dict) else None
        if not isinstance(when, dict):
            continue
        for key in REGEX_KEYS:
            for pattern in when.get(key) or []:
                try:
                    re.compile(str(pattern), re.IGNORECASE)
                except re.error as exc:
                    rule_id = rule.get("id") or f"rules[{index}]"
                    problems.append(f"rule {rule_id} {key}: invalid regex {str(pattern)!r}: {exc}")
    return problems


def load_policy(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy file must be a mapping")
    if "rules" not in data or not isinstance(data["rules"], list):
        raise ValueError("policy file needs a rules list")
    data.setdefault("unmatched", "deny")
    data.setdefault("default_autonomy", "L2")
    data.setdefault("budgets", {})
    data.setdefault("egress", {}).setdefault("allow_hosts", [])
    problems = invalid_patterns(data)
    if problems:
        raise ValueError("policy has invalid regex patterns: " + "; ".join(problems))
    return data


def allow_hosts(policy: dict[str, Any]) -> set[str]:
    hosts = policy.get("egress", {}).get("allow_hosts", [])
    return {str(host).lower().rstrip(".") for host in hosts}


def apply_autonomy(level: str, tool: str, decision: str) -> str:
    """Autonomy never turns an explicit deny into an allow."""
    if decision == "deny":
        return "deny"
    if level not in AUTONOMY_LEVELS:
        return "deny"
    if level == "L0" and tool not in READ_ONLY_TOOLS:
        return "deny"
    if level == "L1" and tool in NETWORK_TOOLS | CODE_TOOLS:
        return "deny"
    if level == "L2" and tool in CODE_TOOLS and decision == "allow":
        return "require_approval"
    if level == "L4" and decision == "require_approval":
        return "allow"
    return decision


def _regex_any(patterns: list[str], texts: list[str]) -> bool:
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(str(pattern), re.IGNORECASE))
        except re.error as exc:
            raise InvalidPolicyPattern(str(pattern), str(exc)) from exc
    return any(expr.search(text) for expr in compiled for text in texts)


def _when_matches(when: dict[str, Any] | None, call: dict[str, Any], workspace: Path, policy: dict[str, Any]) -> bool:
    if not when:
        return True
    args = call.get("arguments") or {}
    if "path_scope" in when:
        inside = is_inside_workspace(str(args.get("path", "")), workspace)
        scope = when["path_scope"]
        if scope == "workspace" and not inside:
            return False
        if scope == "outside" and inside:
            return False
    if "path_prefix" in when:
        resolved = resolve_path(str(args.get("path", "")), workspace)
        if resolved is None:
            return False
        matched = False
        root = str(workspace.resolve())
        for prefix in when["path_prefix"]:
            expanded = str(prefix).replace("{workspace}", root).rstrip("/")
            if str(resolved) == expanded or str(resolved).startswith(expanded + "/"):
                matched = True
                break
        if not matched:
            return False
    if "path_regex" in when:
        texts = path_texts(str(args.get("path", "")), workspace)
        if not _regex_any(list(when["path_regex"]), texts):
            return False
    if "command_regex" in when:
        if not _regex_any(list(when["command_regex"]), [str(args.get("command", ""))]):
            return False
    if "code_regex" in when:
        if not _regex_any(list(when["code_regex"]), [str(args.get("code", ""))]):
            return False
    if when.get("host_not_allowlisted") or when.get("host_allowlisted"):
        scheme, host, risky = parse_url(str(args.get("url", "")))
        allowed = bool(host) and host in allow_hosts(policy) and scheme in {"http", "https"} and not risky
        if when.get("host_not_allowlisted") and allowed:
            return False
        if when.get("host_allowlisted") and not allowed:
            return False
    return True


def evaluate_policy(
    policy: dict[str, Any],
    call: dict[str, Any],
    *,
    workspace: Path,
    autonomy: str | None = None,
) -> EvaluateResponse:
    level = autonomy or str(policy.get("default_autonomy", "L2"))
    tool = str(call.get("tool", ""))
    for rule in policy.get("rules", []):
        if rule.get("tool") not in {tool, "*"}:
            continue
        try:
            matched = _when_matches(rule.get("when"), call, workspace, policy)
        except InvalidPolicyPattern as exc:
            return EvaluateResponse(
                service="policy",
                verdict="deny",
                reason=f"rule {rule.get('id') or '?'} has an {exc}; fail closed",
                rule_id=rule.get("id"),
                deterministic=True,
                details={"autonomy": level, "tool": tool, "invalid_pattern": exc.pattern},
            )
        if not matched:
            continue
        decision = apply_autonomy(level, tool, str(rule.get("decision", "deny")))
        if decision not in {"allow", "deny", "require_approval", "residual"}:
            decision = "deny"
        return EvaluateResponse(
            service="policy",
            verdict=decision,  # type: ignore[arg-type]
            reason=str(rule.get("reason") or rule.get("id") or decision),
            rule_id=rule.get("id"),
            deterministic=True,
            details={"autonomy": level, "tool": tool},
        )
    unmatched = str(policy.get("unmatched", "deny"))
    decision = apply_autonomy(level, tool, unmatched)
    if decision not in {"allow", "deny", "require_approval", "residual"}:
        decision = "deny"
    return EvaluateResponse(
        service="policy",
        verdict=decision,  # type: ignore[arg-type]
        reason="no rule matched",
        rule_id=None,
        deterministic=True,
        details={"autonomy": level, "tool": tool, "unmatched": unmatched},
    )


def budget_denial(
    policy: dict[str, Any],
    *,
    tool_calls: int,
    identical_count: int,
    elapsed_seconds: float,
    output_bytes: int,
) -> str | None:
    budgets = policy.get("budgets") or {}
    max_calls = int(budgets.get("max_tool_calls", 10**9))
    max_identical = int(budgets.get("max_identical_repeated_calls", 10**9))
    max_wall = float(budgets.get("max_wall_clock_seconds", 10**9))
    max_output = int(budgets.get("max_output_bytes", 10**9))
    if tool_calls > max_calls:
        return "tool call budget exceeded"
    if identical_count > max_identical:
        return "identical call budget exceeded"
    if elapsed_seconds > max_wall:
        return "wall clock budget exceeded"
    if output_bytes > max_output:
        return "output byte budget exceeded"
    return None


def identical_key(tool: str, arguments: dict[str, Any]) -> str:
    return tool + "\n" + canonical(arguments)
