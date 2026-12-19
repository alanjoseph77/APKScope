"""Logging for the "apkscope" logger tree, printed next to uvicorn's own lines."""

from __future__ import annotations

import logging
import sys

_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


def configure_logging(level: str | int = "INFO") -> None:
    """Attach one stderr handler to the "apkscope" logger. Safe to call more than once."""
    logger = logging.getLogger("apkscope")
    logger.setLevel(level if isinstance(level, int) else level.upper())
    if not any(getattr(h, "_apkscope", False) for h in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(_FORMAT, datefmt="%H:%M:%S"))
        handler._apkscope = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    logger.propagate = False
