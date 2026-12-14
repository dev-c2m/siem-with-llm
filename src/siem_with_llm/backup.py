"""Online backup of the service database with SQLite's backup API.

The copy is one snapshot even while the service writes: the whole database is copied in a single step, inside
one read transaction, and in WAL mode the service's writes go on meanwhile. A plain file copy of the .db would
miss what is still in the -wal file, or catch a page half written.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .store import SCHEMA_VERSION


class BackupError(ValueError):
    pass


@dataclass(frozen=True)
class BackupResult:
    source: Path
    path: Path
    size: int
    schema_version: int

    def summary(self) -> str:
        newer = " (newer than this version reads)" if self.schema_version > SCHEMA_VERSION else ""
        return (f"Backed up {self.source} to {self.path}: {_human(self.size)} ({self.size} bytes), "
                f"schema {self.schema_version}{newer}, integrity ok")


def _human(n: int) -> str:
    size, unit = n / 1024, "KiB"
    for bigger in ("MiB", "GiB"):
        if size < 1024:
            break
        size, unit = size / 1024, bigger
    return f"{size:.1f} {unit}"


def _open_source(source: Path) -> sqlite3.Connection:
    # A mode=rw URI never creates a missing file, and opening without Store runs no schema migration.
    con = sqlite3.connect(f"{source.resolve().as_uri()}?mode=rw", uri=True)
    try:
        con.execute("PRAGMA schema_version").fetchone()
    except sqlite3.OperationalError:
        con.close()
        raise
    except sqlite3.DatabaseError as e:
        con.close()
        raise BackupError(f"{source} is not a SQLite database") from e
    return con


def _copy(src: sqlite3.Connection, target: Path) -> None:
    dst = sqlite3.connect(str(target))
    try:
        # One step: copying in chunks restarts whenever the service writes, and may never finish.
        src.backup(dst, pages=-1)
        dst.execute("PRAGMA journal_mode=DELETE")  # a single file, without -wal and -shm next to it
    finally:
        dst.close()


def _verify(copy: Path, source: Path) -> int:
    # A plain path, not a URI: URIs cannot name a file on a network share (\\host\share).
    con = sqlite3.connect(str(copy))
    try:
        try:
            problems = [r[0] for r in con.execute("PRAGMA integrity_check(5)")]
        except sqlite3.DatabaseError as e:
            problems = [str(e)]
        if problems != ["ok"]:
            raise BackupError("the copy failed the integrity check (the database may be damaged): "
                              + "; ".join(problems))
        if con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'judgments'").fetchone() is None:
            raise BackupError(f"{source} is not a siem-with-llm database (it has no judgments table)")
        return con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(str(a.resolve())) == os.path.normcase(str(b.resolve()))


def backup_database(source: str | Path, dest: str | Path, force: bool = False) -> BackupResult:
    """Copy the database to dest. The copy is checked before it takes dest's name, so a failed backup never
    replaces an older one."""
    if str(dest).endswith(("/", "\\")):
        raise BackupError(f"{dest} is a folder name: give the backup a file name")
    source, dest = Path(source), Path(dest)
    if source.drive.startswith(("\\\\", "//")):
        raise BackupError(f"{source} is on a network share: SQLite's WAL mode, which the service uses, "
                          "needs the database on a local disk")
    if not source.is_file():
        raise BackupError(f"no database at {source}")
    # Replacing the -wal or -shm file of a running database corrupts it, and replacing the .lock file lets a
    # second service start; on Linux even open files can be replaced.
    own = [Path(f"{source}{suffix}") for suffix in ("", "-wal", "-shm", "-journal", ".lock")]
    if any(_same_path(dest, f) for f in own) or (dest.exists() and os.path.samefile(source, dest)):
        raise BackupError(f"{dest} is a file of the database itself")
    if dest.is_dir():
        raise BackupError(f"{dest} is a directory")
    if dest.exists() and not force:
        raise BackupError(f"{dest} already exists (use --force to replace it)")
    src = _open_source(source)
    tmp = dest.with_name(f"{dest.name}.tmp-{secrets.token_hex(4)}")
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        _copy(src, tmp)
        src.close()
        version = _verify(tmp, source)
        os.replace(tmp, dest)
    finally:
        src.close()
        for suffix in ("", "-journal", "-wal", "-shm"):
            Path(f"{tmp}{suffix}").unlink(missing_ok=True)
    return BackupResult(source, dest, dest.stat().st_size, version)
