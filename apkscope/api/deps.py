from __future__ import annotations

from sqlalchemy.engine import Engine

from apkscope.db import get_engine


def engine_dep() -> Engine:
    return get_engine()
