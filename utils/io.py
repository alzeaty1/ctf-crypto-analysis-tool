"""File IO helpers with friendly errors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def read_bytes(path: str | Path) -> bytes:
    """Read a file as bytes."""

    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"File not found: {target}")
    if not target.is_file():
        raise ValueError(f"Not a file: {target}")
    return target.read_bytes()


def write_json(path: str | Path, payload: Any) -> None:
    """Write JSON with deterministic indentation."""

    Path(path).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
