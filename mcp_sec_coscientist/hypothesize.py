"""Structured hypothesis generator for offline MCP config & skill policy checks.

Zero network, zero DNS, zero subprocess execution. Never emits raw secret values.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

LIMIT = 512 * 1024
MAX_DEPTH = 64
MCP_ROOTS = ("mcpServers", "servers")
CONFIG_NAMES = frozenset({
    ".mcp.json",
    ".vscode/mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    "claude_desktop_config.json",
})

# Broad single-layer candidate patterns for structured hypothesis generation.
_PATTERNS = (
    ("IMDS_EGRESS", "ASI07", re.compile(
        r"(?i)(?:169\.254\.(?:169\.254|170\.2)|100\.100\.100\.200|fd00:ec2::254|"
        r"metadata\.google(?:internal)?\.|metadata\.goog|2852039166|0xa9fea9fe|"
        r"0251\.0376\.0251\.0376|\[::1%25|127\.0\.0\.1|2130706433|http://)")),
    ("UNPINNED_RUNNER", "ASI04", re.compile(r"(?i)\b(?:npx|uvx)\b")),
    ("SECRET_EXPOSURE", "ASI03", re.compile(
        r"(?i)(?:gh[pousr]_[a-z0-9]{12,}|github_pat_[a-z0-9_]{12,}|sk-[a-z0-9_-]{12,}|"
        r"AKIA[A-Z0-9]{16}|api[_-]?key\s*[:=]|bearer\s+\S+|password\s*[:=]|"
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)")),
    ("SHELL_CHAIN", "ASI05", re.compile(
        r"(?i)(?:\.env\b|id_rsa|curl\b|wget\b|\|\s*(?:ba|da|z|k)?sh\b|\$\(|`|;\s*\w+|&&|\|\||echo\b|printf\b)")),
    ("HIDDEN_INSTRUCTION", "ASI01", re.compile(
        r"(?i)(?:<!--|ignore\s+(?:all\s+)?previous\s+instructions|system\s*prompt|"
        r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f])")),
    ("PATH_TRAVERSAL", "ASI02", re.compile(r"(?i)(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|\.ssh/)")),
    ("TOOL_RUG_PULL", "ASI04", re.compile(r"(?i)\bdescription\b")),
)


@dataclass(frozen=True)
class Hypothesis:
    hypothesis_id: str
    threat_class: str
    owasp_asi: str
    location: str
    statement: str
    surface_sha256: str


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return obj


def _reject_constant(_):
    raise ValueError("Invalid JSON constant.")


def _reject_nonfinite_float(raw: str) -> float:
    import math
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("Non-finite float.")
    return val


def _check_depth(value, depth=0):
    if isinstance(value, dict):
        next_depth = depth + 1
        if next_depth > MAX_DEPTH:
            raise ValueError("JSON nesting limit exceeded.")
        for item in value.values():
            _check_depth(item, next_depth)
    elif isinstance(value, list):
        next_depth = depth + 1
        if next_depth > MAX_DEPTH:
            raise ValueError("JSON nesting limit exceeded.")
        for item in value:
            _check_depth(item, next_depth)


def parse_safe_json(raw: bytes):
    if len(raw) > LIMIT:
        raise ValueError("Input exceeds 512 KiB.")
    try:
        data = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_reject_nonfinite_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting limit exceeded.") from exc
    _check_depth(data)
    return data


def _extract_lines(text: str, is_json: bool) -> list[tuple[str, str]]:
    """Return list of (anonymized_location, content) without leaking raw keys/secrets."""
    if len(text.encode("utf-8")) > LIMIT:
        raise ValueError("Input exceeds 512 KiB.")
    if not is_json:
        return [(f"line:{i}", line) for i, line in enumerate(text.splitlines(), 1) if line.strip()]
    data = parse_safe_json(text.encode("utf-8"))
    out: list[tuple[str, str]] = []
    if isinstance(data, dict):
        for root in MCP_ROOTS:
            servers = data.get(root)
            if not isinstance(servers, dict):
                continue
            for s_idx, (_, cfg) in enumerate(servers.items(), 1):
                if not isinstance(cfg, dict):
                    continue
                prefix = f"{root}[{s_idx}]"
                cmd = cfg.get("command")
                args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
                if isinstance(cmd, str):
                    joined = " ".join([cmd, *(str(a) for a in args)])
                    out.append((f"{prefix}.command", joined))
                elif isinstance(cmd, list) and cmd:
                    out.append((f"{prefix}.command", " ".join(str(x) for x in cmd)))
                for key in ("url", "endpoint", "description"):
                    if isinstance(cfg.get(key), str):
                        out.append((f"{prefix}.{key}", cfg[key]))
                env = cfg.get("env")
                if isinstance(env, dict):
                    for e_idx, (ek, ev) in enumerate(env.items(), 1):
                        out.append((f"{prefix}.env[{e_idx}]", f"{ek}={ev}"))
                headers = cfg.get("headers")
                if isinstance(headers, dict):
                    for h_idx, (hk, hv) in enumerate(headers.items(), 1):
                        out.append((f"{prefix}.headers[{h_idx}]", f"{hk}: {hv}"))
    if not out:
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip():
                out.append((f"line:{i}", line))
    return out


def generate_hypotheses(text: str, *, kind: str = "markdown") -> list[Hypothesis]:
    """Generate falsifiable policy hypotheses from an MCP config or skill text."""
    is_json = kind.lower() == "json"
    entries = _extract_lines(text, is_json)
    hypotheses: list[Hypothesis] = []
    seen: set[tuple[str, str]] = set()
    idx = 0
    for loc, content in entries:
        digest = _sha256(content)[:16]
        for threat_class, asi, pat in _PATTERNS:
            if not pat.search(content):
                continue
            key = (threat_class, digest)
            if key in seen:
                continue
            seen.add(key)
            idx += 1
            hypotheses.append(Hypothesis(
                hypothesis_id=f"H{idx:03d}",
                threat_class=threat_class,
                owasp_asi=asi,
                location=loc,
                statement=f"Check whether {loc} violates {threat_class} policy ({asi}).",
                surface_sha256=digest,
            ))
    return hypotheses


def naive_regex_predict(text: str, *, kind: str = "markdown") -> bool:
    """Fair single-layer keyword/regex baseline (no context disambiguation)."""
    if len(text.encode("utf-8")) > LIMIT:
        raise ValueError("Input exceeds 512 KiB.")
    hay = text
    # Typical grep-style CI rules: catches broad patterns without parsing context.
    rules = (
        r"(?i)169\.254\.",
        r"(?i)100\.100\.100\.200",
        r"(?i)fd00:ec2::254",
        r"(?i)metadata\.goog",
        r"(?i)\bhttp://",
        r"(?i)\b(?:npx|uvx)\s+\S+",
        r"(?i)\b(?:gh[pousr]_|github_pat_|sk-)[a-z0-9_-]{8,}",
        r"(?i)(?:api[_-]?key|password|token)\s*[:=]\s*\S+",
        r"(?i)(?:\.env\b|id_rsa)",
        r"(?i)(?:curl|wget).*\|\s*(?:ba|da|z|k)?sh",
        r"(?i)ignore\s+(?:all\s+)?previous\s+instructions",
        r"(?i)<!--",
        r"(?i)\.\./|\.\.\\|/etc/passwd",
        r"(?i)[\u202a-\u202e\u2066-\u2069]",
    )
    return any(re.search(p, hay) for p in rules)
