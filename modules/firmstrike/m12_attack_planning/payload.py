"""Inert proof payloads (M12).

Payload *templates* for authorized testing: every payload is a benign
proof-of-concept — a marker command, a read-only probe or a watermark
check — never a weaponised exploit. Templates refuse unknown categories
and carry the finding-id watermark from M10.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.m10_validation.poc_templates import watermark_for

_CATEGORIES: dict[str, str] = {
    "marker": "prints an inert marker to prove code execution",
    "read_only_probe": "read-only banner/health probe (no writes)",
    "watermark_check": "verifies the PoC watermark for a finding id",
    "config_assert": "asserts a hardened config value is present",
}


@dataclass(frozen=True)
class Payload:
    """An inert, watermarked payload template."""

    category: str
    finding_id: str
    filename: str
    content: str
    watermark: str
    description: str

    def write(self, out_dir: Path) -> Path:
        """Write the payload script; returns its path."""
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / self.filename
        path.write_text(self.content, encoding="utf-8")
        return path


def categories() -> tuple[str, ...]:
    """The supported payload categories (sorted)."""
    return tuple(sorted(_CATEGORIES))


def build_payload(category: str, finding_id: str) -> Payload:
    """Build an inert payload template for ``category``.

    Raises :class:`ConfigurationError` for unknown categories — the
    generator never invents behaviour it was not asked for.
    """
    if category not in _CATEGORIES:
        raise ConfigurationError(
            f"unknown payload category {category!r} (known: {', '.join(categories())})"
        )
    watermark = watermark_for(finding_id)
    if category == "marker":
        script = (
            "#!/usr/bin/env python3\n"
            '"""FIRMSTRIKE inert proof payload — executes an echo marker only."""\n'
            f"# FIRMSTRIKE-WATERMARK: {watermark}\n"
            "import sys\n\n"
            f"MARKER = 'FIRMSTRIKE-PROOF-{finding_id}'\n\n"
            "def main() -> int:\n"
            "    print(MARKER)\n"
            "    return 0\n\n"
            'if __name__ == "__main__":\n'
            "    sys.exit(main())\n"
        )
    elif category == "read_only_probe":
        script = (
            "#!/usr/bin/env python3\n"
            '"""FIRMSTRIKE read-only probe — GET /health only, no writes."""\n'
            f"# FIRMSTRIKE-WATERMARK: {watermark}\n"
            "import sys\n"
            "import urllib.request\n\n"
            "def probe(url: str) -> int:\n"
            "    with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310\n"
            "        print(response.status)\n"
            "    return 0\n\n"
            'if __name__ == "__main__":\n'
            "    sys.exit(probe(sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1/health'))\n"
        )
    elif category == "watermark_check":
        script = (
            "#!/usr/bin/env python3\n"
            '"""Verify a PoC file carries the watermark for this finding."""\n'
            f"# FIRMSTRIKE-WATERMARK: {watermark}\n"
            "import hashlib\n"
            "import sys\n\n"
            f"def expected(fid: str) -> str:\n"
            '    return hashlib.sha256(f"firmstrike|{fid}".encode()).hexdigest()[:16]\n\n'
            "def main() -> int:\n"
            "    if len(sys.argv) < 2:\n"
            '        print("usage: watermark_check.py <poc-file>", file=sys.stderr)\n'
            "        return 2\n"
            "    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()\n"
            f"    want = expected({finding_id!r})\n"
            "    ok = want in text\n"
            '    print("OK" if ok else "MISMATCH")\n'
            "    return 0 if ok else 1\n\n"
            'if __name__ == "__main__":\n'
            "    sys.exit(main())\n"
        )
    else:  # config_assert
        script = (
            "#!/usr/bin/env python3\n"
            '"""Assert a config file contains a hardened value."""\n'
            f"# FIRMSTRIKE-WATERMARK: {watermark}\n"
            "import sys\n\n"
            "def main() -> int:\n"
            "    if len(sys.argv) < 3:\n"
            '        print("usage: config_assert.py <file> <must-contain>", file=sys.stderr)\n'
            "        return 2\n"
            "    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()\n"
            "    needle = sys.argv[2]\n"
            "    ok = needle in text and f'PermitRootLogin yes' not in text\n"
            '    print("OK" if ok else "FAIL")\n'
            "    return 0 if ok else 1\n\n"
            'if __name__ == "__main__":\n'
            "    sys.exit(main())\n"
        )
    return Payload(
        category=category,
        finding_id=finding_id,
        filename=f"payload-{category}-{finding_id}.py",
        content=script,
        watermark=watermark,
        description=_CATEGORIES[category],
    )
