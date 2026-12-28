"""Zero-dependency `numberbank.toml` project configuration loader.

Supports Python 3.11+ stdlib `tomllib` and includes a clean fallback parser
for Python 3.10 so zero external packages are required on any supported version.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]


@dataclass(frozen=True)
class NumberBankConfig:
    """Project-level settings loaded from `numberbank.toml`."""

    manuscript: Optional[str] = None
    ledger: Optional[str] = None
    sourcemap: Optional[str] = None
    bib: Tuple[str, ...] = ()
    d_min: int = 1
    recursive: bool = True
    check_structural: bool = True
    badge: Optional[str] = None
    sarif: Optional[str] = None
    attestation: Optional[str] = None
    extra_exempt_commands: Tuple[str, ...] = ()
    config_path: Optional[Path] = None

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], *, config_path: Optional[Path] = None) -> "NumberBankConfig":
        section = raw.get("numberbank", raw)
        if not isinstance(section, dict):
            section = {}
        bib_raw = section.get("bib", ())
        if isinstance(bib_raw, str):
            bib_tuple = (bib_raw,)
        elif isinstance(bib_raw, (list, tuple)):
            bib_tuple = tuple(str(x) for x in bib_raw)
        else:
            bib_tuple = ()
        exempt_raw = section.get("extra_exempt_commands", ())
        exempt_tuple = (
            tuple(str(x) for x in exempt_raw)
            if isinstance(exempt_raw, (list, tuple))
            else ()
        )
        return cls(
            manuscript=str(section["manuscript"]) if section.get("manuscript") else None,
            ledger=str(section["ledger"]) if section.get("ledger") else None,
            sourcemap=str(section["sourcemap"]) if section.get("sourcemap") else None,
            bib=bib_tuple,
            d_min=int(section.get("d_min", 1)),
            recursive=bool(section.get("recursive", True)),
            check_structural=bool(section.get("check_structural", True)),
            badge=str(section["badge"]) if section.get("badge") else None,
            sarif=str(section["sarif"]) if section.get("sarif") else None,
            attestation=str(section["attestation"]) if section.get("attestation") else None,
            extra_exempt_commands=exempt_tuple,
            config_path=config_path,
        )


def _minimal_toml_loads(text: str) -> Dict[str, Any]:
    """Minimal subset TOML parser for Python 3.10 compatibility."""
    root: Dict[str, Any] = {}
    current: Dict[str, Any] = root
    for raw_line in text.splitlines():
        # Strip inline comments outside quotes
        in_str = False
        quote_ch = ""
        cleaned_chars: List[str] = []
        for ch in raw_line:
            if ch in ('"', "'") and not in_str:
                in_str = True
                quote_ch = ch
            elif in_str and ch == quote_ch:
                in_str = False
            elif ch == "#" and not in_str:
                break
            cleaned_chars.append(ch)
        line = "".join(cleaned_chars).strip()
        if not line:
            continue
        sec_m = re.fullmatch(r"\[([A-Za-z0-9_.\-]+)\]", line)
        if sec_m:
            sec_name = sec_m.group(1)
            current = root.setdefault(sec_name, {})
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val_s = v.strip()
        if val_s == "true":
            val: Any = True
        elif val_s == "false":
            val = False
        else:
            try:
                val = ast.literal_eval(val_s)
            except (ValueError, SyntaxError):
                val = val_s.strip('"').strip("'")
        current[key] = val
    return root


def load_config(path: Optional[Union[str, Path]] = None) -> NumberBankConfig:
    """Load `numberbank.toml` from explicit path or discover in CWD / parents."""
    target: Optional[Path] = None
    if path is not None:
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"Config file not found: {target}")
    else:
        cwd = Path.cwd().resolve()
        for parent in (cwd, *cwd.parents):
            cand = parent / "numberbank.toml"
            if cand.is_file():
                target = cand
                break
    if target is None:
        return NumberBankConfig()

    text = target.read_text(encoding="utf-8")
    parsed = tomllib.loads(text) if tomllib is not None else _minimal_toml_loads(text)
    return NumberBankConfig.from_dict(parsed, config_path=target)


DEFAULT_CONFIG_TEMPLATE = """# NumberBank Project Configuration (numberbank.toml)
[numberbank]
manuscript = "paper.tex"
ledger = "ledger.json"
# sourcemap = "source_map.json"
# bib = ["references.bib"]
d_min = 1
recursive = true
check_structural = true
badge = "numberbank_badge.json"
# extra_exempt_commands = ["mycustomlayout"]
"""
