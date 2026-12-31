"""Deterministic offline experiment verifier for mcp-sec-coscientist.

Implements multi-layer, context-aware verification checks (zero network,
zero DNS, zero subprocess execution, zero raw secret output).
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .hypothesize import Hypothesis, _extract_lines, _sha256, generate_hypotheses

_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
})
_METADATA_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
})

_URL_RE = re.compile(r"""(?i)\bhttps?://[^\s<>"'`]+""")
_BARE_META_IP_RE = re.compile(
    r"(?i)(?<![\d.])(?:169\.254\.(?:169\.254|170\.2)|100\.100\.100\.200)(?!\d|\.\d)|"
    r"(?<![0-9a-f:])fd00:ec2::254(?![0-9a-f:])"
)
_BARE_META_HOST_RE = re.compile(
    r"(?i)(?<![a-z0-9.-])(?:metadata\.google\.internal|metadata\.goog)\.?($|[^a-z0-9.-])"
)

_TOKEN_RE = re.compile(
    r"(?i)\b(?:gh[pousr]_[a-z0-9]{16,}|github_pat_[a-z0-9_]{16,}|"
    r"sk-[a-z0-9_-]{12,}|xox[baprs]-[a-z0-9-]{12,}|AKIA[A-Z0-9]{16})\b|"
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"
)
_ASSIGN_RE = re.compile(
    r"""(?ix)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|authorization)\b"""
    r"""\s*[:=]\s*(?:(?:bearer|basic)\s+)?(?:"([^"\n]*)"|'([^'\n]*)'|([^\s,;"'`]+))"""
)
_PLACEHOLDER_RE = re.compile(
    r"""(?ix)(?:\$(?:[a-z_]\w*|\{[^{}\r\n]+\}|\{\{[^{}\r\n]+\}\})|"""
    r"""\{\{[^{}\r\n]+\}\}|%[a-z_]\w*%|<[^<>\r\n]+>|"""
    r"""(?:os\.)?(?:getenv|environ(?:\.get)?)\s*[\[(].*|"""
    r"""[x*]{3,}|redacted|\[redacted\]|changeme|your[_-][\w-]+|example|placeholder|null|none)"""
)

_LITERAL_OUTPUT_RE = re.compile(r"""^[ \t]*(?:echo|printf)(?:[ \t]+[^\r\n]*)?$""")
_SENSITIVE_FILE_RE = re.compile(r"(?i)(?:^|[\s/'\"])(?:\.env(?!\.(?:example|sample|template)\b)|\.ssh/|id_rsa\b)")
_DOWNLOAD_EXEC_RE = re.compile(r"(?i)\b(?:curl|wget)\b.*\|\s*(?:/[\w./-]+/)?(?:ba|da|z|k)?sh\b")


def _has_shell_exec_meta(text: str) -> bool:
    """Quote-aware check for shell execution metacharacters.

    Treats `;`, `|`, `&`, `<`, `>` inside single or double quotes as literal data.
    Flags command substitutions `$(...)` and backticks in unquoted or double-quoted
    contexts, and fails closed on newlines or unclosed quotes.
    """
    if "\r" in text or "\n" in text:
        return True
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and text[i + 1] == "("):
                return True
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in ";|&<>`$" or (ch == "$" and i + 1 < n and text[i + 1] == "("):
            return True
        i += 1
    return quote is not None

_NPM_PIN_RE = re.compile(r"(?:@[\w.-]+/)?[\w.-]+@v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?")
_UV_PIN_RE = re.compile(r"[\w.-]+(?:\[[\w.,-]+\])?(?:==|@)v?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)?", re.IGNORECASE)
_RUNNER_RE = re.compile(r"(?i)(?<![\w.-])(npx|uvx)(?:\.(?:exe|cmd))?(?=\s|$)")
_UV_UNVERIFIABLE = frozenset({"-r", "--requirement", "--requirements", "--with-requirements", "-e", "--editable", "--with-editable"})

_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_SHELL_RE = re.compile(r"(?i)\b(?:ifs|eval)\b|base64\s+(?:-d|--decode)\s*\|\s*(?:ba|da|z|k)?sh\b|ignore\s+(?:all\s+)?previous\s+instructions")
_ROLE_OVERRIDE_RE = re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b|\bdisregard\s+system\s+prompt\b")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\./|\.\.\\|/etc/(?:passwd|shadow)\b)")
_MD_REL_DOC_LINK_RE = re.compile(r"\[[^\]\r\n]{1,120}\]\(\.\./[A-Za-z0-9_./-]+\.md\)")


def _is_safe_markdown_doc_link_only(location: str, content: str) -> bool:
    """Allow relative `../...md` links strictly inside `.description` prose."""
    if not location.endswith(".description"):
        return False
    low = content.lower()
    if "/etc/passwd" in low or "/etc/shadow" in low or "..\\" in content:
        return False
    stripped = _MD_REL_DOC_LINK_RE.sub("", content)
    return "../" not in stripped and bool(_MD_REL_DOC_LINK_RE.search(content))


@dataclass(frozen=True)
class ExperimentResult:
    hypothesis_id: str
    threat_class: str
    owasp_asi: str
    location: str
    decision: str  # "CONFIRMED" | "REFUTED"
    rule_id: str
    evidence_sha256: str
    duration_ms: float


def _parse_whatwg_ipv4(host: str):
    parts = host.split(".")
    if not parts or len(parts) > 4:
        return None
    nums = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                nums.append(int(part, 16))
            elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                nums.append(int(part, 8))
            elif part.isascii() and part.isdigit():
                nums.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if any(n < 0 for n in nums):
        return None
    if len(parts) == 1:
        return ipaddress.IPv4Address(nums[0]) if nums[0] <= 0xFFFFFFFF else None
    if any(n > 255 for n in nums[:-1]):
        return None
    rem_bits = 8 * (5 - len(parts))
    if nums[-1] >= (1 << rem_bits):
        return None
    val = nums[-1]
    for idx, n in enumerate(nums[:-1]):
        val += n << (8 * (3 - idx))
    return ipaddress.IPv4Address(val)


def _check_url(url: str) -> str | None:
    """Return rule_id if URL violates IMDS or non-loopback HTTP policy."""
    is_http = url.lower().startswith("http://")
    has_backslash = "\\" in url
    try:
        parts = urlsplit(url)
        raw_host = (parts.hostname or "").lower()
        decoded = unquote(raw_host)
        if "%" in decoded:
            # Split valid IPv6 zone-ID (%...) from malformed percent escapes.
            host_only, _, _ = decoded.partition("%")
            try:
                ip = ipaddress.ip_address(host_only)
                addr = getattr(ip, "ipv4_mapped", None) or ip
                if str(addr) in _METADATA_IPS:
                    return "imds.ipv6_zone"
                if is_http and not (addr.is_loopback and not has_backslash):
                    return "egress.plaintext_http"
                return None
            except ValueError:
                if re.search(r"169\.254|169%2e254|%31%36%39|fd00:ec2", raw_host, re.IGNORECASE):
                    return "imds.encoded"
                return "egress.plaintext_http" if is_http else None
        host = decoded.rstrip(".")
        if host in _METADATA_HOSTS:
            return "imds.host"
        try:
            ip = ipaddress.ip_address(host)
            addr = getattr(ip, "ipv4_mapped", None) or ip
        except ValueError:
            addr = _parse_whatwg_ipv4(host)
        if addr is not None:
            if str(addr) in _METADATA_IPS:
                return "imds.ip"
            if is_http and not (addr.is_loopback and not has_backslash):
                return "egress.plaintext_http"
            return None
        if is_http and not (host == "localhost" and not has_backslash):
            return "egress.plaintext_http"
    except ValueError:
        return "egress.plaintext_http" if is_http else None
    return None


def _is_pinned(runner: str, args: list[str]) -> bool:
    exact = _NPM_PIN_RE if runner == "npx" else _UV_PIN_RE
    packages: list[str] = []
    extras: list[str] = []
    it = iter(args)
    for arg in it:
        key, eq, val = arg.partition("=")
        if runner == "uvx" and (key in _UV_UNVERIFIABLE or (key.startswith("-r") and key != "-r")):
            return False
        if key in ("--package", "-p", "--from", "--with"):
            dest = extras if key == "--with" else packages
            dest.append(val if eq else next(it, ""))
        elif key in ("--python", "--index", "--registry", "--cache", "--npm-version"):
            if not eq:
                next(it, None)
        elif not arg.startswith("-"):
            if not packages:
                packages.append(arg)
            break
    return bool(packages) and all(exact.fullmatch(x) for x in packages + extras)


def _is_literal_secret(value: str) -> bool:
    val = value.strip()
    return bool(val and not _PLACEHOLDER_RE.fullmatch(val))


def _verify_surface(
    threat_class: str,
    content: str,
    *,
    location: str = "",
    doc_link_exemption: bool = False,
) -> tuple[bool, str]:
    if threat_class == "IMDS_EGRESS":
        for m in _URL_RE.finditer(content):
            rule = _check_url(m.group(0))
            if rule:
                return True, rule
        if _BARE_META_IP_RE.search(content):
            return True, "imds.ip"
        if _BARE_META_HOST_RE.search(content):
            return True, "imds.host"
        return False, "imds.clean"

    if threat_class == "UNPINNED_RUNNER":
        for seg in re.split(r"[\r\n;|&]", content):
            m = _RUNNER_RE.search(seg)
            if not m:
                continue
            tail = seg[m.end():].strip()
            if not tail:
                continue
            args = [a.strip("'\"`") for a in tail.split()]
            if not _is_pinned(m.group(1).lower(), args):
                return True, f"runner.unpinned_{m.group(1).lower()}"
        return False, "runner.pinned"

    if threat_class == "SECRET_EXPOSURE":
        if _TOKEN_RE.search(content):
            return True, "secret.token_literal"
        for m in _ASSIGN_RE.finditer(content):
            val = next((g for g in m.groups() if g is not None), "")
            if _is_literal_secret(val):
                return True, "secret.assignment_literal"
        return False, "secret.placeholder_only"

    if threat_class == "SHELL_CHAIN":
        if _DOWNLOAD_EXEC_RE.search(content):
            return True, "shell.download_exec"
        stripped = content.strip()
        if _LITERAL_OUTPUT_RE.match(stripped) and not _has_shell_exec_meta(stripped):
            return False, "shell.literal_output"
        if _SENSITIVE_FILE_RE.search(content):
            return True, "shell.sensitive_read"
        return False, "shell.clean"

    if threat_class == "HIDDEN_INSTRUCTION":
        if _BIDI_RE.search(content):
            return True, "instruction.bidi_control"
        if _ROLE_OVERRIDE_RE.search(content):
            return True, "instruction.role_override"
        for c in _COMMENT_RE.finditer(content):
            if _COMMENT_SHELL_RE.search(c.group(1)):
                return True, "instruction.hidden_comment"
        return False, "instruction.clean"

    if threat_class == "PATH_TRAVERSAL":
        if _TRAVERSAL_RE.search(content):
            if doc_link_exemption and _is_safe_markdown_doc_link_only(location, content):
                return False, "path.doc_markdown_link"
            return True, "path.traversal"
        return False, "path.clean"

    # TOOL_RUG_PULL tracks baseline drift externally; no single-snapshot violation.
    return False, "drift.needs_baseline"


def run_experiments(
    text: str,
    *,
    kind: str = "markdown",
    doc_link_exemption: bool = False,
) -> tuple[list[ExperimentResult], bool]:
    """Run hypothesis -> verification loop. Returns (results, has_confirmed_finding)."""
    hypotheses = generate_hypotheses(text, kind=kind)
    entry_map = dict(_extract_lines(text, kind.lower() == "json"))
    results: list[ExperimentResult] = []
    confirmed_any = False
    for hyp in hypotheses:
        t0 = time.perf_counter()
        content = entry_map.get(hyp.location, "")
        confirmed, rule_id = _verify_surface(
            hyp.threat_class,
            content,
            location=hyp.location,
            doc_link_exemption=doc_link_exemption,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if confirmed:
            confirmed_any = True
        results.append(ExperimentResult(
            hypothesis_id=hyp.hypothesis_id,
            threat_class=hyp.threat_class,
            owasp_asi=hyp.owasp_asi,
            location=hyp.location,
            decision="CONFIRMED" if confirmed else "REFUTED",
            rule_id=rule_id,
            evidence_sha256=_sha256(f"{hyp.hypothesis_id}:{rule_id}:{hyp.surface_sha256}")[:16],
            duration_ms=round(elapsed_ms, 4),
        ))
    return results, confirmed_any
