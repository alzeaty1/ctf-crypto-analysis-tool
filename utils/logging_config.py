"""Logging setup for CLI and future frontends."""

from __future__ import annotations

import logging


def configure_logging(verbose: bool = False, debug: bool = False) -> None:
    """Configure root logging once based on CLI flags."""

    if debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING

    logging.basicConfig(
        level=level,
        format="%(levelname)s:%(name)s:%(message)s",
        force=True,
    )
