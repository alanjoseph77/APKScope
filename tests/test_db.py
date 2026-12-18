import sqlite3

from sqlalchemy import create_engine, inspect

from apkscope.db import init_db


def test_old_database_gets_new_columns(tmp_path):
    """A feature-1 database (no extraction_stats column) is upgraded in place."""
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE scans (id INTEGER PRIMARY KEY, filename VARCHAR(255), sha256 VARCHAR(64), size INTEGER, "
        "apk_path TEXT, status VARCHAR(20), package VARCHAR(255), error TEXT, manifest_json JSON, "
        "decompile_json JSON, created_at DATETIME, finished_at DATETIME)"
    )
    con.execute("INSERT INTO scans (id, filename, sha256, size, apk_path, status) VALUES (1, 'a.apk', 'x', 1, '/a', 'done')")
    con.commit()
    con.close()

    engine = create_engine(f"sqlite:///{path}")
    init_db(engine)
    cols = {c["name"] for c in inspect(engine).get_columns("scans")}
    assert "extraction_stats" in cols
    assert inspect(engine).has_table("endpoints")
    with engine.connect() as c:
        assert c.exec_driver_sql("SELECT filename FROM scans").scalar() == "a.apk"
