"""Secret detection in firmware contents (M2, Phase 2).

Primary engine: deterministic regex patterns (offline, always available).
Optional enrichment: ``trufflehog`` / ``gitleaks`` when installed (AGPL/MIT
tools — subprocess only, per the licence golden rule).

Every hit carries a stable ``secret_id`` used later by AIAL redaction
(``<REDACTED:SECRET_ID>``) so raw secrets never reach an AI provider.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.tools import ToolsWrapper

MIN_STRING_LEN = 8


@dataclass(frozen=True)
class SecretHit:
    """One detected secret (never store the raw value in reports)."""

    secret_id: str
    pattern: str
    severity: str
    cwe: str
    source: str
    line: str  # redacted preview only
    value_fingerprint: str

    @property
    def redacted_line(self) -> str:
        """Line with the secret value replaced by its placeholder."""
        return f"<REDACTED:{self.secret_id}>"


def _secret_id(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class _Pattern:
    name: str
    regex: re.Pattern[str]
    severity: str
    cwe: str
    group: int = 1


_PATTERNS: list[_Pattern] = [
    _Pattern(
        name="pem_private_key",
        regex=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        severity="critical",
        cwe="CWE-321",
        group=0,
    ),
    _Pattern(
        name="hardcoded_password",
        regex=re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[=:]\s*['\"]?([^\s'\"]{4,})"),
        severity="high",
        cwe="CWE-798",
    ),
    _Pattern(
        name="static_api_key",
        regex=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)"
            r"\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{16,})"
        ),
        severity="high",
        cwe="CWE-798",
    ),
    _Pattern(
        name="aws_access_key",
        regex=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        severity="critical",
        cwe="CWE-798",
    ),
    _Pattern(
        name="default_credentials",
        regex=re.compile(r"\b(root|admin|user)\s*:\s*(root|admin|password|1234|toor)\b"),
        severity="high",
        cwe="CWE-1392",
    ),
    _Pattern(
        name="basic_auth_url",
        regex=re.compile(r"\bhttps?://([A-Za-z0-9_\-]+):([^@\s/]{3,})@"),
        severity="high",
        cwe="CWE-798",
    ),
    _Pattern(
        name="jwt_token",
        regex=re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,})"),
        severity="medium",
        cwe="CWE-798",
    ),
    _Pattern(
        name="generic_token",
        regex=re.compile(
            r"(?i)\b(?:token|auth[_-]?key|client[_-]?secret)\s*[=:]\s*['\"]([A-Za-z0-9_\-.]{20,})"
        ),
        severity="medium",
        cwe="CWE-798",
    ),
]


def _line_of(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end < 0:
        end = len(text)
    line = text[start:end].strip()
    return line[:160]


def redact_line(line: str, pattern: _Pattern, match: re.Match[str]) -> str:
    """Replace the captured secret value with its redaction placeholder."""
    if pattern.group < len(match.groups()) + 1:
        value = match.group(pattern.group)
    else:
        value = match.group(0)
    sid = _secret_id(pattern.name, value)
    return line.replace(value, f"<REDACTED:{sid}>")


def scan_text(text: str, source: str) -> list[SecretHit]:
    """Run every pattern over ``text``; returns redacted hits only."""
    hits: list[SecretHit] = []
    seen: set[tuple[str, str]] = set()
    for pattern in _PATTERNS:
        for match in pattern.regex.finditer(text):
            value = match.group(pattern.group)
            sid = _secret_id(pattern.name, value)
            key = (sid, source)
            if key in seen:
                continue
            seen.add(key)
            preview = redact_line(_line_of(text, match.start()), pattern, match)
            hits.append(
                SecretHit(
                    secret_id=sid,
                    pattern=pattern.name,
                    severity=pattern.severity,
                    cwe=pattern.cwe,
                    source=source,
                    line=preview,
                    value_fingerprint=hashlib.sha256(value.encode()).hexdigest()[:12],
                )
            )
    return hits


def scan_bytes(data: bytes, source: str) -> list[SecretHit]:
    """Scan a binary blob as latin-1 text (byte-transparent)."""
    return scan_text(data.decode("latin-1"), source)


def scan_tree(root: Path, *, max_files: int = 4000) -> list[SecretHit]:
    """Scan every regular file under ``root`` (size-capped per file)."""
    hits: list[SecretHit] = []
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or count >= max_files:
            continue
        count += 1
        try:
            data = path.read_bytes()[:2_000_000]
        except OSError:
            continue
        hits.extend(scan_bytes(data, str(path)))
    return hits


def run_trufflehog(path: Path, wrapper: ToolsWrapper | None) -> list[SecretHit]:
    """Optional enrichment via trufflehog (AGPL — subprocess only)."""
    if wrapper is None or not wrapper.is_available("trufflehog"):
        return []
    try:
        args = wrapper.build_args("trufflehog", "filesystem", path=str(path))
    except Exception:
        args = ["filesystem", str(path), "--json"]
    completed = wrapper.run("trufflehog", args, timeout=600)
    if completed.returncode not in (0, 183):  # 183 = findings found
        return []
    hits: list[SecretHit] = []
    for line in completed.stdout.decode("utf-8", errors="replace").splitlines():
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        detector = str(payload.get("DetectorName", "trufflehog"))
        raw = str(payload.get("Raw", ""))[:64]
        hits.append(
            SecretHit(
                secret_id=_secret_id(detector, raw),
                pattern=f"trufflehog:{detector}",
                severity="high",
                cwe="CWE-798",
                source=str(
                    payload.get("SourceMetadata", {})
                    .get("Data", {})
                    .get("FileSystem", {})
                    .get("path", path)
                ),
                line=f"<REDACTED:{_secret_id(detector, raw)}>",
                value_fingerprint=hashlib.sha256(raw.encode()).hexdigest()[:12],
            )
        )
    return hits


def run_gitleaks(path: Path, wrapper: ToolsWrapper | None) -> list[SecretHit]:
    """Optional enrichment via gitleaks (MIT — subprocess)."""
    if wrapper is None or not wrapper.is_available("gitleaks"):
        return []
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = Path(tmp.name)
    try:
        try:
            args = wrapper.build_args("gitleaks", "detect", path=str(path), out=str(out))
        except Exception:
            args = [
                "detect",
                "--source",
                str(path),
                "--report-format",
                "json",
                "--report-path",
                str(out),
            ]
        wrapper.run("gitleaks", args, timeout=600, check=False)
        if not out.is_file():
            return []
        payload = json.loads(out.read_text(encoding="utf-8") or "[]")
    finally:
        out.unlink(missing_ok=True)
    hits: list[SecretHit] = []
    for item in payload if isinstance(payload, list) else []:
        rule = str(item.get("RuleID", "gitleaks"))
        secret = str(item.get("Secret", ""))[:64]
        hits.append(
            SecretHit(
                secret_id=_secret_id(rule, secret),
                pattern=f"gitleaks:{rule}",
                severity="high",
                cwe="CWE-798",
                source=str(item.get("File", path)),
                line=f"<REDACTED:{_secret_id(rule, secret)}>",
                value_fingerprint=hashlib.sha256(secret.encode()).hexdigest()[:12],
            )
        )
    return hits


def scan(
    path: Path,
    *,
    wrapper: ToolsWrapper | None = None,
    enrich: bool = True,
) -> list[SecretHit]:
    """Scan one file or a whole tree with patterns + optional tool enrichment."""
    hits = (
        scan_tree(path) if path.is_dir() else scan_bytes(path.read_bytes()[:2_000_000], str(path))
    )
    if enrich and shutil.which("trufflehog") is not None:
        hits.extend(run_trufflehog(path, wrapper))
    if enrich and shutil.which("gitleaks") is not None:
        hits.extend(run_gitleaks(path, wrapper))
    # dedupe on (secret_id, source)
    deduped: dict[tuple[str, str], SecretHit] = {}
    for hit in hits:
        deduped.setdefault((hit.secret_id, hit.source), hit)
    return list(deduped.values())
