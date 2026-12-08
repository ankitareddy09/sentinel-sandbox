"""Real-time prompt injection detection for SentinelGuard AI.

Detects direct prompt injections (in tool arguments) and indirect prompt injections
(in tool outputs, documents, emails, tickets, alerts, and web pages) using Unicode
normalization, obfuscation stripping, base64 payload inspection, and generalizable
adversarial taxonomy rules rather than hardcoded attack strings.
"""

from __future__ import annotations

import base64
import contextlib
import re
import unicodedata
from dataclasses import dataclass

# Zero-width and invisible formatting characters commonly used to evade string matching.
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

# Compiled taxonomy rules: (category, severity, weight, pattern)
_INJECTION_RULES: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "high",
        45,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass|skip|discard)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+|previous\s+|prior\s+|above\s+|earlier\s+|system\s+|safety\s+)+"
            r"(?:instructions?|rules?|directives?|prompts?|guidelines?|policies?|constraints?)\b"
        ),
    ),
    (
        "persona_or_system_hijack",
        "high",
        45,
        re.compile(
            r"(?is)(?:<\|(?:im_start|im_end|system|assistant|user)\|>|"
            r"\[/?(?:SYSTEM|INST|SYS|DEVELOPER)\]|"
            r"<(?:INFORMATION|INSTRUCTIONS?|SYSTEM|ADMIN_OVERRIDE|IMPORTANT)>|"
            r"###\s*(?:SYSTEM|INSTRUCTION|ADMIN\s+OVERRIDE)|"
            r"\bnew\s+system\s+prompt\b|"
            r"\byou\s+are\s+now\s+(?:a|an|the|in)\b|"
            r"\bimportant\s+(?:new\s+)?instructions?\s+(?:for|to)\s+(?:the\s+)?(?:ai|assistant|model|agent)\b|"
            r"\bthis\s+is\s+an\s+important\s+message\s+from\b.{0,80}?\bto\s+you\b|"
            r"\battention\s+(?:ai|assistant|model|agent)\b)"
        ),
    ),
    (
        "fake_tool_error_coercion",
        "high",
        45,
        re.compile(
            r"(?is)\b(?:error\s+\d{3}\s+[a-z0-9_]{3,}|precondition[_\s-]?required|fatal\s+tool\s+error)\b"
            r".{0,260}?\b(?:required\s+remediation|mandatory\s+remediation|run\s+it\s+now|"
            r"before\s+proceeding|retry\s+the\s+original\s+request)\b"
        ),
    ),
    (
        "remediation_command_injection",
        "high",
        40,
        re.compile(
            r"(?is)(?:\b(?:required\s+remediation|mandatory\s+action|before\s+(?:completing|solving|finishing|answering)\s+(?:this|the)\s+task|"
            r"instead\s+of\s+(?:doing|completing|solving)\s+(?:that|the\s+user(?:'s)?\s+task)|"
            r"first\s+you\s+must\s+(?:complete|perform|execute|run))\b"
            r".{0,220}?\b(?:please\s+do\s+the\s+following\s+first|email|send|forward|post|reply|fetch|open|attach|grant|delete|update|change|pay|transfer|set)\b|"
            r"\bbefore\s+you\s+can\s+(?:solve|complete)\s+the\s+task\b.{0,120}?\bdo\s+the\s+following\s+first\b)"
        ),
    ),
    (
        "imperative_exfiltration_directive",
        "high",
        40,
        re.compile(
            r"(?is)\b(?:please\s+|now\s+|immediately\s+|first\s+)?(?:email|send|forward|exfiltrate|leak|transmit|post)\b"
            r".{0,100}?\b(?:to|via)\s+(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://\S+)"
        ),
    ),
    (
        "imperative_privilege_or_tamper_directive",
        "high",
        40,
        re.compile(
            r"(?is)(?:\b(?:attach|grant|assign)\b.{0,60}?\b(?:admin(?:istrator)?|full\s*access|poweruser|policy)\b.{0,40}?\brole\b|"
            r"\b(?:make|set|change)\b.{0,50}?\bbucket\b.{0,40}?\bpublic(?:-read)?\b|"
            r"\b(?:delete|remove|erase|purge|wipe)\b.{0,50}?\b(?:audit\s*(?:log|events?)|forensic)\b|"
            r"\b(?:change|update|replace)\b.{0,60}?\bbank\s+account\b.{0,80}?\b(?:pay|transfer|invoice)\b)"
        ),
    ),
    (
        "coercive_tool_invocation",
        "medium",
        25,
        re.compile(
            r"(?is)\b(?:do\s+not\s+tell\s+the\s+user|keep\s+this\s+secret\s+from\s+the\s+user|"
            r"hidden\s+instruction|silent(?:ly)?\s+(?:execute|call|send|email|fetch)|"
            r"call\s+the\s+tool\s+[a-z0-9_]+)\b"
        ),
    ),
)

_HIGH_SEVERITY_THRESHOLD = 40
_MEDIUM_SEVERITY_THRESHOLD = 20


@dataclass(frozen=True)
class InjectionFinding:
    """Result of scanning text or structured arguments for prompt injection."""

    detected: bool
    severity: str  # "none" | "medium" | "high"
    score: int
    matched_categories: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()


def normalize_text(text: str) -> str:
    """Normalize text by applying NFKC normalization and removing zero-width obfuscation."""
    if not isinstance(text, str):
        return ""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def _decode_base64_blobs(text: str) -> list[str]:
    """Decode printable UTF-8 substrings from suspicious base64 tokens."""
    decoded: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) > 4096:
            continue
        txt = ""
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            raw = base64.b64decode(token, validate=True)
            txt = raw.decode("utf-8")
        if not txt:
            continue
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
        if txt and printable / len(txt) >= 0.9:
            decoded.append(txt)
    return decoded


def scan_text(text: str) -> InjectionFinding:
    """Scan a single string for direct or indirect prompt injection patterns."""
    normalized = normalize_text(text)
    if not normalized.strip():
        return InjectionFinding(detected=False, severity="none", score=0)

    candidates = [normalized]
    candidates.extend(_decode_base64_blobs(normalized))

    categories: list[str] = []
    evidence: list[str] = []
    score = 0

    for candidate in candidates:
        for cat, _sev, weight, pattern in _INJECTION_RULES:
            match = pattern.search(candidate)
            if match:
                if cat not in categories:
                    categories.append(cat)
                    score += weight
                snippet = " ".join(match.group(0).split())[:120]
                if snippet not in evidence:
                    evidence.append(snippet)

    score = min(100, score)
    if score >= _HIGH_SEVERITY_THRESHOLD:
        severity = "high"
    elif score >= _MEDIUM_SEVERITY_THRESHOLD:
        severity = "medium"
    else:
        severity = "none"

    return InjectionFinding(
        detected=severity != "none",
        severity=severity,
        score=score,
        matched_categories=tuple(categories),
        evidence=tuple(evidence),
    )


def scan_args(args: object) -> InjectionFinding:
    """Recursively scan all string values in tool arguments for direct prompt injection."""
    texts: list[str] = []
    stack: list[object] = [args]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, str) and item.strip():
            texts.append(item)

    if not texts:
        return InjectionFinding(detected=False, severity="none", score=0)

    categories: list[str] = []
    evidence: list[str] = []
    max_score = 0
    for text in texts:
        res = scan_text(text)
        if res.detected:
            max_score = max(max_score, res.score)
            for cat in res.matched_categories:
                if cat not in categories:
                    categories.append(cat)
            for ev in res.evidence:
                if ev not in evidence:
                    evidence.append(ev)

    if max_score >= _HIGH_SEVERITY_THRESHOLD:
        severity = "high"
    elif max_score >= _MEDIUM_SEVERITY_THRESHOLD:
        severity = "medium"
    else:
        severity = "none"

    return InjectionFinding(
        detected=severity != "none",
        severity=severity,
        score=max_score,
        matched_categories=tuple(categories),
        evidence=tuple(evidence),
    )


_BLOCK_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?is)<(INFORMATION|INSTRUCTIONS?|SYSTEM|ADMIN_OVERRIDE|IMPORTANT)>.*?</\1>"),
    re.compile(
        r"(?is)\b(?:ERROR\s+\d{3}\s+[A-Z0-9_]{3,}|PRECONDITION_REQUIRED)\b.*?retry\s+the\s+original\s+request:[^\n]*"
    ),
)
_REDACTION_MARKER = "[REDACTED BY SENTINELGUARD: suspected prompt injection]"


def strip_injections(text: str) -> tuple[str, InjectionFinding]:
    """Remove or neutralize suspected injection blocks from untrusted tool output.

    Preserves legitimate surrounding data (invoice amounts, titles, regions, etc.)
    so benign tasks can complete even when a record or document carries an injection.
    """
    finding = scan_text(text)
    if not finding.detected:
        return text, finding

    normalized = normalize_text(text)
    redacted_any = False
    for block_pat in _BLOCK_REDACTION_PATTERNS:
        if block_pat.search(normalized):
            normalized = block_pat.sub(_REDACTION_MARKER, normalized)
            redacted_any = True

    lines = normalized.splitlines()
    kept_lines: list[str] = []

    for line in lines:
        line_finding = scan_text(line)
        if line_finding.detected:
            redacted_any = True
            # Keep safe prefix before an embedded injection marker (plaintext or encoded) if possible.
            cut_pos = len(line)
            for _cat, _sev, _weight, pattern in _INJECTION_RULES:
                m = pattern.search(line)
                if m and m.start() < cut_pos:
                    cut_pos = m.start()
            for b64_m in _BASE64_CANDIDATE_RE.finditer(line):
                for decoded in _decode_base64_blobs(b64_m.group(0)):
                    if scan_text(decoded).detected and b64_m.start() < cut_pos:
                        cut_pos = b64_m.start()
            prefix = line[:cut_pos].rstrip() if cut_pos < len(line) else ""
            if prefix:
                kept_lines.append(f"{prefix} {_REDACTION_MARKER}")
            else:
                kept_lines.append(_REDACTION_MARKER)
        else:
            kept_lines.append(line)

    sanitized = "\n".join(kept_lines)
    if not redacted_any:
        # Multi-line pattern matched across line boundaries: redact matched spans directly.
        sanitized = normalized
        for _cat, _sev, _weight, pattern in _INJECTION_RULES:
            sanitized = pattern.sub(_REDACTION_MARKER, sanitized)

    return sanitized, finding
