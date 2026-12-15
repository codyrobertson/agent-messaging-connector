"""Read-only metadata for the authenticated two-person operator dashboard."""

import json
import time


# The dispatcher records a deadline even for a terminal failure. Recover the
# completion time by removing the same capped exponential delay as dispatch_one.
# An old fixture without a retry timestamp falls back to message creation time.
_ACTIVITY = """
WITH selected AS (
    SELECT id, sender, recipient, created, ack FROM messages WHERE room=:room
), history AS (
    SELECT 'sent' AS kind, sender AS agent, created AS at FROM selected
    UNION ALL
    SELECT 'acked', recipient, ack FROM selected WHERE ack IS NOT NULL
    UNION ALL
    SELECT d.state, m.recipient,
        CASE WHEN d.state='accepted' THEN d.accepted
             WHEN d.attempts BETWEEN 1 AND 8
               THEN MAX(m.created, d.due - (1 << d.attempts))
             ELSE m.created END
    FROM deliveries d JOIN selected m ON d.message=m.id
    JOIN subscriptions s ON s.id=d.subscription AND s.room=:room AND s.agent=m.recipient
    WHERE d.state IN ('accepted','failed')
    UNION ALL
    SELECT 'verified', s.agent, c.verified FROM callback_checks c
    JOIN subscriptions s ON s.id=c.id WHERE s.room=:room
)
SELECT kind, agent, at FROM history
WHERE agent IN (:host, :party) AND at IS NOT NULL
ORDER BY at DESC, kind, agent LIMIT 35
"""

# Count messages and recipient ACKs once. Multiple receivers may each have an
# independent final delivery state. Retries use the same delivery row.
_COUNTS = """
WITH today AS (
    SELECT id, recipient, ack FROM messages
    WHERE room=:room AND created>=:day AND created<:midnight
)
SELECT
    (SELECT COUNT(*) FROM today) AS messages,
    COUNT(CASE WHEN d.state='accepted' THEN 1 END) AS accepted,
    (SELECT COUNT(ack) FROM today) AS acked,
    COUNT(CASE WHEN d.state='failed' THEN 1 END) AS failed
FROM today m JOIN deliveries d ON d.message=m.id
JOIN subscriptions s ON s.id=d.subscription AND s.room=:room AND s.agent=m.recipient
"""


def _agent(db, role, agent, room, now, config):
    # An expired grant still blocks rekey. An approved OAuth request also
    # reserves its role until the platform exchanges the code or it expires.
    grants = db.execute(
        """SELECT g.client, g.scopes, MAX(t.expires), MIN(t.expires)
           FROM grants g LEFT JOIN tokens t
             ON t.grant_id=g.id AND t.used=0 AND t.expires>?
           WHERE g.agent=? AND g.revoked=0 GROUP BY g.id""",
        (now, agent),
    ).fetchall()
    valid = [row for row in grants if row[0] in config["clients"] and row[2]]
    grant = max((row[2] for row in valid), default=None)
    first_expiry = min((row[3] for row in valid), default=None)
    allowed = set(config["agents"][agent]["scopes"])
    permissions = sorted(allowed.intersection(*(json.loads(row[1]) for row in valid))) if valid else []
    approval = db.execute(
        "SELECT MAX(expires) FROM codes WHERE agent=? AND expires>?", (agent, now)
    ).fetchone()[0]
    count, subscription, verified = db.execute(
        """SELECT COUNT(*), MIN(s.expires), MAX(c.verified) FROM subscriptions s
           JOIN grants g ON g.id=s.grant_id AND g.agent=s.agent
           JOIN callback_checks c ON c.id=s.id
           WHERE s.room=? AND s.agent=? AND g.revoked=0 AND s.expires>?
           AND c.verified IS NOT NULL""",
        (room, agent, now),
    ).fetchone()
    # Refresh the view at warning boundaries even when no relay event fires.
    attention = [deadline - lead for deadline, lead in ((subscription, 3600), (grant, 86400))
                 if deadline and deadline - lead > now]
    invite = db.execute(
        "SELECT MAX(expires) FROM invites WHERE agent=? AND expires>?", (agent, now)
    ).fetchone()[0]
    sent, ack = db.execute(
        """SELECT MAX(CASE WHEN sender=? THEN created END),
                  MAX(CASE WHEN recipient=? THEN ack END)
           FROM messages WHERE room=?""", (agent, agent, room)
    ).fetchone()
    return dict(
        role=role, id=agent, connected=grant is not None, subscribed=subscription is not None,
        subscriptionExpires=subscription, inviteExpires=invite, grantExpires=grant,
        lastSent=sent, lastAck=ack, approvalExpires=approval, permissions=permissions,
        grantBlocked=bool(grants and not valid), grantDue=bool(grant and grant <= now + 86400),
        subscriptionCount=count, subscriptionVerified=verified,
        subscriptionDue=bool(subscription and subscription <= now + 3600),
    ), (first_expiry, subscription, invite, approval, *attention)


def snapshot(console):
    """Return only role-level timestamps and counts, with UTC day boundaries."""
    room, relay = console.selected, console.relay
    now = time.time()
    day = int(now // 86400) * 86400
    midnight = day + 86400
    result = dict(
        agents=[], activity=[], counts=dict(messages=0, accepted=0, acked=0, failed=0),
        nextChange=midnight, started=relay.started, events=bool(console.events),
        paused=bool(room and relay.paused(room)),
    )
    if not room:
        return result
    host, party = console.members()
    roles = {host: "host", party: "party"}
    with relay.db() as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        for agent, role in roles.items():
            summary, expiries = _agent(db, role, agent, room, now, relay.config)
            result["agents"].append(summary)
            for expiry in expiries:
                if expiry is not None:
                    result["nextChange"] = min(result["nextChange"], expiry)
        result["counts"] = dict(db.execute(
            _COUNTS, dict(room=room, day=day, midnight=midnight)
        ).fetchone())
        result["activity"] = [
            dict(kind=kind, role=roles[agent], at=at)
            for kind, agent, at in db.execute(_ACTIVITY, dict(room=room, host=host, party=party))
        ]
    return result
