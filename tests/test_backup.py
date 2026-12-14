import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

from siem_with_llm.backup import BackupError, backup_database
from siem_with_llm.cli import main
from siem_with_llm.store import SCHEMA_VERSION, JudgmentRecord, Store

ROOT = Path(__file__).parents[1]
T0 = datetime(2026, 12, 13, tzinfo=timezone.utc)


def judged(store, n, start=0):
    for i in range(start, start + n):
        store.save_judgment(JudgmentRecord("generic", f"e{i}", "1", "fp", 0.9, "none", 0, "observe", {}, "fake",
                                           1.0, T0))


def count(db, table="judgments"):
    con = sqlite3.connect(db)
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        con.close()


def leftovers(folder, name):
    return sorted(p.name for p in folder.iterdir() if p.name.startswith(name) and p.name != name)


def test_backup_copies_and_checks_the_copy(tmp_path):
    s = Store(tmp_path / "s.db")
    judged(s, 3)
    s.close()
    out = tmp_path / "backups" / "b.db"
    r = backup_database(tmp_path / "s.db", out)
    assert r.size == out.stat().st_size > 0 and r.schema_version == SCHEMA_VERSION
    assert count(out) == 3
    con = sqlite3.connect(out)
    assert con.execute("PRAGMA journal_mode").fetchone()[0] == "delete"  # one self-contained file
    con.close()
    assert leftovers(out.parent, "b.db") == []
    assert f"schema {SCHEMA_VERSION}, integrity ok" in r.summary()


def test_backup_includes_commits_still_in_the_wal(tmp_path):
    db = tmp_path / "s.db"
    s = Store(db)  # stays open, like the running service: its commits sit in s.db-wal
    judged(s, 5)
    assert Path(f"{db}-wal").stat().st_size > 0
    backup_database(db, tmp_path / "b.db")
    assert count(tmp_path / "b.db") == 5
    s.close()


def test_backup_is_consistent_while_another_connection_writes(tmp_path):
    db = tmp_path / "s.db"
    s = Store(db)
    judged(s, 2000)  # big enough that a copy takes a moment
    stop = threading.Event()
    errors = []

    def write():
        # each transaction adds 5 audit rows; a consistent snapshot always holds a multiple of 5
        try:
            while not stop.is_set():
                s._tx(lambda con: [con.execute(
                    "INSERT INTO audit_log (at, actor, action, source, rule_id, detail) VALUES (?, ?, ?, ?, ?, ?)",
                    (T0.isoformat(), "test", "set_mode", "generic", "1", "{}")) for _ in range(5)])
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    writer = threading.Thread(target=write)
    writer.start()
    try:
        seen = []
        for i in range(6):
            out = tmp_path / f"b{i}.db"
            backup_database(db, out)
            seen.append(count(out, "audit_log"))
    finally:
        stop.set()
        writer.join()
        s.close()
    assert errors == []
    assert all(n % 5 == 0 for n in seen), seen
    assert len(set(seen)) > 1  # the writer really wrote between the copies


def test_backup_refuses_an_existing_target_unless_forced(tmp_path):
    s = Store(tmp_path / "s.db")
    judged(s, 1)
    out = tmp_path / "b.db"
    out.write_text("an older backup", encoding="utf-8")
    with pytest.raises(BackupError, match="already exists.*--force"):
        backup_database(tmp_path / "s.db", out)
    assert out.read_text(encoding="utf-8") == "an older backup"
    judged(s, 1, start=1)
    backup_database(tmp_path / "s.db", out, force=True)
    s.close()
    assert count(out) == 2


def test_backup_refuses_the_files_of_the_database_itself(tmp_path, monkeypatch):
    db = tmp_path / "s.db"
    s = Store(db)  # open, so s.db-wal and s.db-shm exist; s.db-journal and s.db.lock do not
    judged(s, 1)
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    monkeypatch.chdir(tmp_path)
    targets = ["s.db", str(tmp_path / "sub" / ".." / "s.db"), str(db).upper(),
               *(f"{db}{suffix}" for suffix in ("-wal", "-shm", "-journal", ".lock"))]
    if os.name != "nt":
        targets.remove(str(db).upper())  # only Windows paths ignore case
    for target in targets:
        with pytest.raises(BackupError, match="is a file of the database itself"):
            backup_database(db, target, force=True)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before  # nothing replaced or left over
    s.close()


def test_backup_refuses_a_folder_name(tmp_path):
    Store(tmp_path / "s.db").close()
    for target in (f"{tmp_path / 'new'}/", f"{tmp_path / 'new'}\\"):
        with pytest.raises(BackupError, match="is a folder name"):
            backup_database(tmp_path / "s.db", target)
    assert not (tmp_path / "new").exists()


def test_backup_of_a_file_that_is_not_sqlite_creates_nothing(tmp_path):
    (tmp_path / "s.db").write_text("not a database\n" * 100, encoding="utf-8")
    with pytest.raises(BackupError, match="is not a SQLite database"):
        backup_database(tmp_path / "s.db", tmp_path / "new" / "b.db")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["s.db"]


@pytest.mark.skipif(os.name != "nt", reason="network share paths are a Windows form")
def test_backup_of_a_database_on_a_network_share_explains_why(tmp_path):
    with pytest.raises(BackupError, match="network share.*local disk"):
        backup_database(r"\\host\share\s.db", tmp_path / "b.db")


def test_backup_without_a_database_creates_nothing(tmp_path):
    with pytest.raises(BackupError, match="no database at"):
        backup_database(tmp_path / "missing.db", tmp_path / "b.db")
    assert list(tmp_path.iterdir()) == []


def test_backup_rejects_a_database_that_is_not_ours(tmp_path):
    con = sqlite3.connect(tmp_path / "other.db")
    con.execute("CREATE TABLE notes (x TEXT)")
    con.commit()
    con.close()
    with pytest.raises(BackupError, match="not a siem-with-llm database"):
        backup_database(tmp_path / "other.db", tmp_path / "b.db")
    assert leftovers(tmp_path, "b.db") == [] and not (tmp_path / "b.db").exists()


def damaged_db(path):
    # The index claims to cover column b but was built from column a: integrity_check reports missing rows.
    con = sqlite3.connect(path)
    con.executescript("CREATE TABLE judgments (a TEXT, b TEXT); CREATE INDEX j_a ON judgments (a);"
                      "INSERT INTO judgments VALUES ('1', 'x'), ('2', 'y');")
    con.execute("PRAGMA writable_schema = ON")
    con.execute("UPDATE sqlite_master SET sql = 'CREATE INDEX j_a ON judgments (b)' WHERE name = 'j_a'")
    con.commit()
    con.close()


def test_backup_damaged_database_fails_and_leaves_nothing(tmp_path):
    damaged_db(tmp_path / "s.db")
    out = tmp_path / "b.db"
    out.write_text("an older backup", encoding="utf-8")
    with pytest.raises(BackupError, match="integrity check"):
        backup_database(tmp_path / "s.db", out, force=True)
    assert out.read_text(encoding="utf-8") == "an older backup"  # a bad copy never replaces a good one
    assert leftovers(tmp_path, "b.db") == []


def test_backup_does_not_migrate_the_source(tmp_path):
    db = tmp_path / "s.db"
    Store(db).close()
    con = sqlite3.connect(db)
    con.execute("PRAGMA user_version = 3")
    con.commit()
    con.close()
    r = backup_database(db, tmp_path / "b.db")
    assert r.schema_version == 3
    con = sqlite3.connect(db)
    assert con.execute("PRAGMA user_version").fetchone()[0] == 3
    con.close()


def test_backup_names_a_newer_schema(tmp_path):
    db = tmp_path / "s.db"
    Store(db).close()
    con = sqlite3.connect(db)
    con.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    con.commit()
    con.close()
    assert "newer than this version reads" in backup_database(db, tmp_path / "b.db").summary()


def write_cfg(tmp_path):
    text = ("llm: {base_url: 'http://127.0.0.1:9'}\n"
            f"question_pack: '{(ROOT / 'question_packs' / 'web.yaml').as_posix()}'\n"
            f"sources: {{generic: '{(ROOT / 'mappings' / 'generic.yaml').as_posix()}'}}\n"
            "service: {host: '127.0.0.1', port: 0, db_path: data/s.db}\n"
            "outputs: [{type: jsonl, path: out/j.jsonl}]\n")
    p = tmp_path / "cfg.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_cli_backup(tmp_path, capsys):
    cfg = write_cfg(tmp_path)
    (tmp_path / "data").mkdir()
    s = Store(tmp_path / "data" / "s.db")
    judged(s, 2)
    s.close()
    out = tmp_path / "b.db"
    assert main(["backup", "--config", str(cfg), str(out)]) == 0
    line = capsys.readouterr().out.strip()
    assert line.startswith("Backed up ") and f" to {out}: " in line
    assert f"({out.stat().st_size} bytes), schema {SCHEMA_VERSION}, integrity ok" in line
    assert main(["backup", "--config", str(cfg), str(out)]) == 2
    assert "already exists (use --force to replace it)" in capsys.readouterr().err
    assert main(["backup", "--config", str(cfg), "--force", str(out)]) == 0


def test_cli_backup_without_a_database(tmp_path, capsys):
    assert main(["backup", "--config", str(write_cfg(tmp_path)), str(tmp_path / "b.db")]) == 2
    assert "error: no database at" in capsys.readouterr().err
    assert not (tmp_path / "data" / "s.db").exists()
