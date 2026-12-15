"""Read-only, operator-local instructions for an owner-approved wake check."""

import json
import time

from .core import canonical, digest


def guide(console):
    room = console.selected
    if not room:
        return "Create or select a room first."
    if not console.events:
        return "Manual reads only. No event receiver configured."
    relay = console.relay
    members = console.members()
    if len(members) != 2 or not all(relay.member(a, room) for a in members):
        return "Select a private two-person room."

    with relay.db() as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        now = time.time()
        subs = []
        required = {"messages:read", "messages:send", "events:subscribe"}
        for agent in members:
            rows = db.execute(
                """SELECT s.id, g.scopes, g.client, c.verified,
                          EXISTS (SELECT 1 FROM tokens t WHERE t.grant_id=g.id
                                  AND t.used=0 AND t.expires>?) AS paired
                   FROM subscriptions s JOIN grants g ON g.id=s.grant_id AND g.agent=s.agent
                   LEFT JOIN callback_checks c ON c.id=s.id
                   WHERE s.room=? AND s.agent=? AND s.expires>? AND g.revoked=0""",
                (now, room, agent, now),
            ).fetchall()
            if len(rows) != 1 or not rows[0]["verified"]:
                return "Each owner needs exactly one verified message.created subscription in this room."
            row = rows[0]
            if (not row["paired"] or row["client"] not in relay.config["clients"]
                    or not required.issubset(json.loads(row["scopes"]))
                    or not required.issubset(relay.config["agents"][agent]["scopes"])):
                return "Reconnect both owners with read, send and subscription access."
            subs.append(row["id"])

        lines = [
            "Nothing sent by this check. Both owners must agree first. Take turns.",
            "Keep the receiver idle. Disable polling and auto-replies. Run one prompt at a time.",
        ]
        for i, label in enumerate(("Host → guest", "Guest → host")):
            sender, recipient = members[i], members[1-i]
            marker = "wake-" + digest(canonical([room, sender, recipient, subs]))[:32]
            args = dict(room=room, recipient=recipient, body=marker, idempotency_key=marker)
            lines.append("\n" + label)
            record = db.execute(
                "SELECT result,fingerprint FROM sends WHERE agent=? AND idem=?",
                (sender, marker),
            ).fetchone()
            if not record:
                lines.append("Only call agent_send once with " + canonical(args) + ". Stop.")
                continue
            fingerprint = digest(canonical([room, marker, recipient, False]))
            if record["fingerprint"] != fingerprint:
                lines.append("Test key conflict. Stop and check the sender.")
                continue
            mid = json.loads(record["result"])["messages"][0]["message_id"]
            receipt = db.execute(
                """SELECT m.created, m.ack, d.id, d.state, d.accepted FROM messages m
                   LEFT JOIN deliveries d ON d.message=m.id AND d.subscription=?
                   WHERE m.id=? AND m.room=? AND m.sender=? AND m.recipient=? AND m.body=?""",
                (subs[1-i], mid, room, sender, recipient, marker),
            ).fetchone()
            if not receipt:
                lines.append("Receipt unavailable. Do not resend.")
                continue
            state = "accepted" if receipt["accepted"] else receipt["state"] or "missing"
            ack = "yes" if receipt["ack"] else "pending"
            when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(receipt["created"]))
            lines.append("Existing diagnostic sent " + when)
            lines.append(f"Relay stored · Callback {state} · ACK {ack}")
            if receipt["id"]:
                lines.append("Match automatic run to event " + receipt["id"])
        lines.append("\nNative wake unverified here. Each receiver checks its platform run history "
                     "for the matching event without a prompt. A callback or ACK alone cannot prove wake.")
        return "\n".join(lines)
