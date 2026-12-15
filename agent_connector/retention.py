"""Local-only retention for the relay database. No policy is enabled by default."""

import argparse
from contextlib import closing
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import time


def _days(value):
    if not re.fullmatch(r"[1-9][0-9]{0,4}", str(value)) or int(value) > 36500:
        raise ValueError("Retention requires 1 to 36500 whole days")
    return int(value)


def sweep(path, days, *, apply=False, batch=None):
    """Count or delete in a single SQLite snapshot. Never create a missing DB."""
    if type(apply) is not bool or (batch is not None and (type(batch) is not int or batch < 1)):
        raise ValueError("Invalid retention policy")
    days = _days(days)
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a relay database file")
    mode = "rw" if apply else "ro"
    uri = path.resolve().as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA trusted_schema=OFF")
        if apply:
            db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
        now = time.time()
        args = dict(now=now, cutoff=now - days * 86400, batch=batch or -1)

        # Snapshot the same candidate IDs for preview and deletion. Unread
        # messages, in-flight leases and nonterminal states always win.
        db.execute("CREATE TEMP TABLE old_messages(id TEXT PRIMARY KEY)")
        db.execute("""
            INSERT INTO old_messages SELECT id FROM messages
            WHERE created < :cutoff AND ack < :cutoff
              AND id NOT IN (
                SELECT message FROM deliveries
                WHERE state IS NULL OR state NOT IN ('accepted', 'failed')
                   OR leased_until > :now OR (lease IS NOT NULL AND leased_until IS NULL) OR accepted >= :cutoff
              )
            ORDER BY seq LIMIT :batch
        """, args)
        db.execute("CREATE TEMP TABLE old_subs(id TEXT PRIMARY KEY)")
        db.execute("""
            INSERT INTO old_subs SELECT id FROM subscriptions
            WHERE expires <= :now AND id NOT IN (
                SELECT subscription FROM deliveries WHERE message NOT IN old_messages
            )
        """, args)

        counts = {}
        def remove(table, where):
            # Both SQL fragments are module constants. Only counts leave this process.
            if apply:
                n = db.execute(f"DELETE FROM {table} WHERE {where}", args).rowcount
            else:
                n = db.execute(f"SELECT count(*) FROM {table} WHERE {where}", args).fetchone()[0]
            counts[table] = n

        remove("deliveries", "message IN old_messages")
        remove("messages", "id IN old_messages")
        for table in ("invites", "requests", "codes", "tokens"):
            # Used refresh-token hashes still detect replay until expiration.
            remove(table, "expires <= :now")
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rotating_keys'").fetchone():
            remove("rotating_keys", """expires <= :now OR subscription IN
                   (SELECT id FROM subscriptions WHERE expires <= :now)""")
        remove("callback_checks", "id IN old_subs")
        remove("subscriptions", "id IN old_subs")
        # Keep expired identity rows referenced by receipts. A fresh challenge
        # is mandatory on reactivation. Keep sends intact for duplicate detection.
        stale = "expires <= :now AND secret != '' AND id NOT IN old_subs"
        if apply:
            cleared = db.execute("UPDATE subscriptions SET secret='' WHERE " + stale, args).rowcount
        else:
            cleared = db.execute("SELECT count(*) FROM subscriptions WHERE " + stale, args).fetchone()[0]
        return dict(applied=apply, days=days, rows=counts, cleared_signing_keys=cleared)


class Retention:
    """Call tick from a single delivery worker. Bound each write transaction."""

    def __init__(self, relay, env=None):
        configured = (os.environ if env is None else env).get("CLANKER_RETENTION_DAYS")
        self.days = _days(configured) if configured is not None else None
        self.relay = relay
        self.due = 0

    def tick(self):
        if self.days is None or time.monotonic() < self.due:
            return
        try:
            result = sweep(self.relay.path, self.days, apply=True, batch=500)
        except (sqlite3.Error, OSError, ValueError):
            self.due = time.monotonic() + 60
            logging.error("Relay retention failed. Check database access and storage.")
            return
        self.due = time.monotonic() + (5 if result["rows"]["messages"] == 500 else 3600)
        if result["cleared_signing_keys"] or any(result["rows"].values()):
            self.relay.changed()
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--days", required=True, type=_days)
    parser.add_argument("--apply", action="store_true", help="Delete eligible data in all rooms")
    args = parser.parse_args(argv)
    try:
        result = sweep(args.db, args.days, apply=args.apply)
    except (sqlite3.Error, OSError, ValueError):
        print(json.dumps({"error": "Retention failed. Check the relay path and database."}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
