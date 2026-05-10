"""Human and JSON output helpers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Iterable

from utils.io import write_json
from utils.models import AnalysisResult

try:  # Rich is the preferred renderer, but the CLI remains usable without it.
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.table import Table

    HAS_RICH = True
except ImportError:  # pragma: no cover - exercised only when rich is unavailable.
    Console = None  # type: ignore[assignment]
    Progress = None  # type: ignore[assignment]
    HAS_RICH = False


def results_payload(results: Iterable[AnalysisResult]) -> list[dict[str, object]]:
    """Convert results to JSON-friendly dictionaries."""

    return [result.to_dict(include_plaintext=False) for result in results]


def save_results(path: str | Path, results: Iterable[AnalysisResult]) -> None:
    """Save result data to disk as JSON."""

    write_json(path, results_payload(results))


def print_error(message: str) -> None:
    """Print an error message with color when available."""

    if HAS_RICH:
        assert Console is not None
        Console(stderr=True).print(f"[bold red]Error:[/] {message}")
    else:
        print(f"Error: {message}", file=sys.stderr)


def print_results(results: list[AnalysisResult], json_mode: bool = False) -> None:
    """Print result rows either as JSON or as a readable table."""

    payload = results_payload(results)
    if json_mode:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    if not results:
        print("No results.")
        return

    if not HAS_RICH:
        for index, result in enumerate(results, start=1):
            key = result.key or result.key_hex or ""
            print(
                f"{index}. {result.cipher}/{result.mode} score={result.score:.2f} "
                f"confidence={result.confidence} key={key} preview={result.plaintext_preview}"
            )
        return

    assert Console is not None
    table = Table(title="Crypto Analysis Results")
    table.add_column("#", justify="right")
    table.add_column("Cipher")
    table.add_column("Mode")
    table.add_column("Key")
    table.add_column("Score", justify="right")
    table.add_column("Confidence")
    table.add_column("Preview", overflow="fold")

    for index, result in enumerate(results, start=1):
        key = result.key or result.key_hex or "-"
        table.add_row(
            str(index),
            result.cipher,
            result.mode,
            key,
            f"{result.score:.2f}",
            result.confidence,
            result.plaintext_preview or "-",
        )

    Console().print(table)


def progress_context(enabled: bool, total: int, description: str):
    """Return a context manager for progress reporting.

    The fallback object has the tiny subset of the Rich API used by the CLI.
    """

    if enabled and HAS_RICH:
        assert Progress is not None
        return Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
        )

    class NullProgress:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def add_task(self, _description: str, total: int):
            return 0

        def update(self, _task_id: int, advance: int = 1):
            return None

    return NullProgress()
