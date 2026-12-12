"""Walk a firmware project and find every place it uses cryptography."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from pqcfit.data import BOARD_HINTS
from pqcfit.rules import (
    CONFIG_NAMES,
    CONFIG_RULES,
    FAMILIES,
    PYTHON_RULES,
    PYTHON_SUFFIXES,
    SKIP_DIRS,
    SOURCE_RULES,
    SOURCE_SUFFIXES,
)

_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


@dataclass
class Finding:
    family: str
    library: str
    role: str
    path: str
    line: int
    snippet: str

    @property
    def quantum(self) -> str:
        return FAMILIES[self.family].quantum

    @property
    def primitive(self) -> str:
        return FAMILIES[self.family].primitive


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    detected_chip: str | None = None
    chip_source: str | None = None

    def by_family(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.family, []).append(f)
        return out


def _strip_comments(text: str) -> str:
    """Blank out comments but keep newlines so line numbers stay right."""
    return _COMMENT_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _strip_py_comments(text: str) -> str:
    """Blank out Python # comments (line numbers kept). Strings are left alone: Kconfig names live there."""
    return re.sub(r"(?m)^(\s*)#.*$", lambda m: m.group(1), text)


def _scan_text(text: str, rules, rel: str, multiline: bool) -> list[Finding]:
    found: list[Finding] = []
    lines = text.splitlines()
    for rule in rules:
        pattern = re.compile(rule.pattern.pattern, re.MULTILINE) if multiline else rule.pattern
        for m in pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = lines[line_no - 1].strip()[:160] if line_no - 1 < len(lines) else ""
            found.append(Finding(rule.family, rule.library, rule.role, rel, line_no, snippet))
    return found


def _detect_chip(root: Path) -> tuple[str | None, str | None]:
    for cfg in ("sdkconfig", "sdkconfig.defaults"):
        p = root / cfg
        if p.is_file():
            m = re.search(r'^CONFIG_IDF_TARGET="(\w+)"', p.read_text(errors="ignore"), re.MULTILINE)
            if m:
                return m.group(1).lower(), f"{cfg}: CONFIG_IDF_TARGET"
    pio = root / "platformio.ini"
    if pio.is_file():
        text = pio.read_text(errors="ignore").lower()
        boards = re.findall(r"^\s*board\s*=\s*([\w\-.]+)", text, re.MULTILINE)
        for board in boards:
            for hint, chip in BOARD_HINTS:
                if hint in board:
                    return chip, f"platformio.ini: board = {board}"
    return None, None


def scan(root: str | os.PathLike, max_file_kb: int = 2048) -> ScanResult:
    root_p = Path(root).resolve()
    result = ScanResult(root=str(root_p))
    seen: set[tuple] = set()

    if root_p.is_file():  # a compiled image: constants and symbol names, no source
        from pqcfit.binscan import load_image, scan_image

        data = load_image(root_p)
        result.files_scanned = 1
        for family, library, role, offset, detail in scan_image(data):
            result.findings.append(Finding(family, library, role, root_p.name, 0, f"0x{offset:x}: {detail}"))
        result.findings.sort(key=lambda f: (f.family, f.snippet))
        return result

    for dirpath, dirnames, filenames in os.walk(root_p):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            is_src = path.suffix.lower() in SOURCE_SUFFIXES
            is_cfg = name in CONFIG_NAMES or name.endswith((".conf", ".defconfig"))
            is_py = path.suffix.lower() in PYTHON_SUFFIXES
            if not (is_src or is_cfg or is_py):
                continue
            try:
                if path.stat().st_size > max_file_kb * 1024:
                    continue
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            rel = str(path.relative_to(root_p))
            result.files_scanned += 1
            if is_src:
                hits = _scan_text(_strip_comments(text), SOURCE_RULES, rel, multiline=False)
            elif is_py:
                hits = _scan_text(_strip_py_comments(text), PYTHON_RULES, rel, multiline=False)
            else:
                hits = _scan_text(text, CONFIG_RULES, rel, multiline=True)
            for h in hits:
                key = (h.family, h.path, h.line)
                if key not in seen:
                    seen.add(key)
                    result.findings.append(h)

    result.findings.sort(key=lambda f: (f.path, f.line))
    result.detected_chip, result.chip_source = _detect_chip(root_p)
    return result
