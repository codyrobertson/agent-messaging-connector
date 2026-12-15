"""Local, encrypted recovery images for a single two-owner host."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

from .core import require, validate_config

DB = "relay.sqlite3"
CONFIG = "config.json"
POLICIES = {"origins.json", "policy.json"}


def _files(root):
    names = {CONFIG} | {path.name for path in root.iterdir()
                        if path.name in POLICIES or path.name.endswith(".labels")}
    values = {}
    for name in names:
        path = root / name
        require(path.is_file() and not path.is_symlink())
        values[name] = path.read_text(encoding="utf-8")
    return values


def _validate(values, db):
    cfg = validate_config(json.loads(values[CONFIG]))
    policy, = POLICIES.intersection(values)
    events = json.loads(values[policy])
    require(not cfg["development"] and isinstance(events, list))
    require(all(a["callback_origins"] == events for a in cfg["agents"].values()))
    for name in values.keys() - {CONFIG, policy}:
        require(re.fullmatch(r"room-[0-9a-f]{16}\.labels", name)
                and name[:-7] in cfg["rooms"])
        labels = json.loads(values[name])
        require(isinstance(labels, list) and len(labels) == 2
                and all(isinstance(x, str) and x.isprintable() and 1 <= len(x) <= 26 for x in labels))
    require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    require(db.execute("PRAGMA foreign_key_check").fetchone() is None)
    for room, sender, recipient in db.execute("SELECT DISTINCT room,sender,recipient FROM messages"):
        require({sender, recipient} <= set(cfg["rooms"][room]["members"]))


def _snapshot(root, target):
    """Copy the WAL snapshot, rejecting concurrent configuration changes."""
    values = _files(root)
    src = root / DB
    require(src.is_file() and not src.is_symlink())
    with closing(sqlite3.connect(src.resolve().as_uri() + "?mode=ro", uri=True)) as live, \
            closing(sqlite3.connect(target)) as db:
        live.backup(db)
        require(values == _files(root))
        db.execute("PRAGMA journal_mode=DELETE")
        _validate(values, db)
        # A stale recovery image must never resurrect credentials revoked since
        # capture, reactivate a callback, or resend queued messages on startup.
        db.executescript("""
            PRAGMA secure_delete=ON;
            DELETE FROM invites;
            DELETE FROM requests;
            DELETE FROM codes;
            DELETE FROM tokens;
            UPDATE grants SET revoked=1;
            UPDATE subscriptions SET expires=0,secret='',url='';
            UPDATE deliveries SET state='failed' WHERE state='queued';
            UPDATE deliveries SET lease=NULL,leased_until=0;
            CREATE TABLE recovery_v1(name TEXT PRIMARY KEY,value TEXT NOT NULL);
        """)
        db.executemany("INSERT INTO recovery_v1 VALUES(?,?)", values.items())
        db.commit()
        db.execute("VACUUM")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])


def _age(source, output, *args):
    with output.open("xb") as dest:
        subprocess.run(["age", *args], stdin=source, stdout=dest, stderr=subprocess.DEVNULL,
                       check=True, timeout=1800)
        dest.flush()
        os.fsync(dest.fileno())


def create(root, archive, recipient):
    require(root.is_dir() and not root.is_symlink() and root.stat().st_uid == os.getuid()
            and not root.stat().st_mode & 0o077)
    require(not os.path.lexists(archive) and re.fullmatch("age1[a-z0-9]{58}", recipient))
    with tempfile.TemporaryDirectory(dir=root) as work, \
            tempfile.TemporaryDirectory(dir=archive.parent) as out:
        snapshot = Path(work) / DB
        _snapshot(root, snapshot)
        sealed = Path(out) / "sealed"
        with snapshot.open("rb") as source:
            _age(source, sealed, "--encrypt", "--recipient", recipient)
        with sealed.open("rb") as source:
            checksum = hashlib.file_digest(source, "sha256").hexdigest()
        os.link(sealed, archive)  # Publish only completed ciphertext, never replace.
        return checksum


def restore(archive, target, identity, checksum):
    require(archive.is_file() and not archive.is_symlink() and not os.path.lexists(target))
    require(identity.is_file() and not identity.is_symlink() and not identity.stat().st_mode & 0o077)
    with tempfile.TemporaryDirectory(dir=target.parent) as work:
        root = Path(work)
        with archive.open("rb") as source:
            require(hashlib.file_digest(source, "sha256").hexdigest() == checksum)
            source.seek(0)
            _age(source, root / DB, "--decrypt", "--identity", str(identity.absolute()))
        with closing(sqlite3.connect(root / DB)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            values = dict(db.execute("SELECT name,value FROM recovery_v1"))
            _validate(values, db)
            require(not db.execute("SELECT 1 FROM grants WHERE revoked=0").fetchone())
            require(not db.execute("SELECT 1 FROM subscriptions WHERE expires>0").fetchone())
            db.execute("DROP TABLE recovery_v1")
            db.commit()
        for name, data in values.items():
            with (root / name).open("x", encoding="utf-8") as dest:
                dest.write(data)
        for path in root.iterdir():
            path.chmod(0o600)
        require(not os.path.lexists(target))
        root.rename(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="operation", required=True)
    save = actions.add_parser("create")
    save.add_argument("root", type=Path)
    save.add_argument("archive", type=Path)
    save.add_argument("--recipient", required=True)
    load = actions.add_parser("restore")
    load.add_argument("archive", type=Path)
    load.add_argument("target", type=Path)
    load.add_argument("--identity", type=Path, required=True)
    load.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.operation == "create":
            print(create(args.root, args.archive, args.recipient))
        else:
            restore(args.archive, args.target, args.identity, args.sha256)
            print("Recovered offline. Re-enroll each owner and reauthorize notifications.")
    except Exception:
        sys.exit("Recovery operation failed. Check age, paths, permissions, available space, "
                 "configuration stability and archive integrity.")


if __name__ == "__main__":
    main()
