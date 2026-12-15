"""Operational signals. Never include user, room, subscription or message identifiers."""
import json
import sys
import time

from .retention import Retention


def summary(db, now):
    # The receiver can intentionally delay a read, so lack of ACK is not a
    # delivery outage. Paused rooms should not cause a queue alarm either.
    failed, overdue = db.execute("""
        SELECT count(CASE WHEN d.state='failed' AND d.due>=? THEN 1 END),
               count(CASE WHEN d.state='queued' AND d.due<? AND d.leased_until<=?
                           AND p.room IS NULL THEN 1 END)
        FROM deliveries d JOIN messages m ON d.message=m.id
        LEFT JOIN paused_rooms p ON p.room=m.room
        WHERE d.state IN ('queued','failed')
    """, (now-3600, now-60, now)).fetchone()
    due = db.execute("""
        SELECT COUNT(*) FROM subscriptions s JOIN grants g ON s.grant_id=g.id
        WHERE g.revoked=0 AND s.expires>? AND s.expires<=?
    """, (now, now+3600)).fetchone()[0]
    expired = db.execute("""
        SELECT COUNT(*) FROM (
            SELECT s.agent,s.room FROM subscriptions s JOIN grants g ON g.id=s.grant_id
            WHERE g.revoked=0 GROUP BY s.agent,s.room
            HAVING MAX(s.expires)>0 AND MAX(s.expires)<=?
        )
    """, (now,)).fetchone()[0]
    return dict(failed_recent=failed, overdue=overdue, renew_within_hour=due, expired=expired)


class Operations:
    """One instance per worker. Deadlines use monotonic time, SQLite uses UTC."""

    def __init__(self, relay):
        self.relay = relay
        self.retention = Retention(relay)
        self.next_check = 0
        self.last_ok = time.monotonic()
        self.last_counts = None

    def healthy(self):
        return time.monotonic() - self.last_ok < 90

    def tick(self):
        self.retention.tick()
        instant = time.monotonic()
        if instant >= self.next_check:
            with self.relay.db() as db:
                counts = summary(db, time.time())
            if counts != self.last_counts and (any(counts.values()) or self.last_counts is not None):
                level = 'warn' if any(counts.values()) else 'info'
                print(json.dumps(dict(level=level, event='relay_status', **counts)),
                      file=sys.stderr, flush=True)
                self.last_counts = counts
            self.next_check = instant + 30
        self.last_ok = instant
