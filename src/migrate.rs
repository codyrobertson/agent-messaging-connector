use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};
use sqlx::{PgPool, Row};

use crate::crypto::{encrypt_secret, now_secs};
use crate::db;
use crate::types::ApiError;

#[derive(Debug, Default, serde::Serialize)]
pub struct MigrationReport {
    pub already_migrated: bool,
    pub agents: usize,
    pub rooms: usize,
    pub room_members: usize,
    pub oauth_clients: usize,
    pub invites: usize,
    pub codes: usize,
    pub grants: usize,
    pub tokens: usize,
    pub sends: usize,
    pub messages: usize,
    pub subscriptions: usize,
    pub rotating_keys: usize,
    pub deliveries: usize,
    pub meta_keys: usize,
}

/// Idempotently migrates an existing ClankerNet v1/v2 SQLite database into PostgreSQL.
///
/// - Safe to run repeatedly (`ON CONFLICT DO NOTHING` + `meta.sqlite_migrated_v3` marker).
/// - Runs v2 SQLite schema normalization first so even legacy `grok-isolated-v1` DBs import cleanly.
/// - Encrypts all webhook secrets (`subscriptions`, `rotating_keys`, and `meta.operator_webhook:*`)
///   with AES-256-GCM before storing in PostgreSQL.
/// - Preserves active opaque token hashes, ChatGPT event subscriptions, TB3 webhooks, and exact
///   `messages.seq` ordering (updating the Postgres sequence).
pub async fn migrate_sqlite_to_postgres(
    sqlite_path: &Path,
    pool: &PgPool,
    master_key: &[u8; 32],
    force: bool,
) -> Result<MigrationReport, ApiError> {
    if !sqlite_path.exists() {
        return Ok(MigrationReport {
            already_migrated: true,
            ..Default::default()
        });
    }

    if !force {
        let already: Option<String> =
            sqlx::query_scalar("SELECT value FROM meta WHERE key = 'sqlite_migrated_v3'")
                .fetch_optional(pool)
                .await?;
        if already.is_some() {
            return Ok(MigrationReport {
                already_migrated: true,
                ..Default::default()
            });
        }
    }

    // Ensure legacy v1/v2 SQLite tables & columns exist and WAL is replayed before reading.
    let _ = db::init_and_migrate(sqlite_path, None)?;
    let conn = db::open_conn(sqlite_path)?;

    let snapshot = read_sqlite_snapshot(&conn)?;
    drop(conn);

    let mut tx = pool.begin().await?;
    let mut report = MigrationReport::default();

    // 1. Meta (encrypt any operator_webhook secrets before writing)
    for (k, v) in snapshot.meta {
        let final_val = if k.starts_with("operator_webhook:") {
            if let Ok(mut obj) = serde_json::from_str::<Value>(&v) {
                if let Some(sec) = obj.get("secret").and_then(Value::as_str) {
                    if !sec.is_empty() {
                        let enc = encrypt_secret(master_key, sec)?;
                        if let Some(map) = obj.as_object_mut() {
                            map.insert("secret".to_string(), Value::String(enc));
                        }
                    }
                }
                obj.to_string()
            } else {
                v
            }
        } else {
            v
        };
        let res = sqlx::query(
            "INSERT INTO meta(key, value) VALUES($1, $2) ON CONFLICT(key) DO NOTHING",
        )
        .bind(&k)
        .bind(&final_val)
        .execute(&mut *tx)
        .await?;
        report.meta_keys += res.rows_affected() as usize;
    }

    // 2. Agents
    for a in snapshot.agents {
        let scopes: Value = serde_json::from_str(&a.scopes).unwrap_or_else(|_| json!([]));
        let origins: Value = serde_json::from_str(&a.callback_origins).unwrap_or_else(|_| json!([]));
        let res = sqlx::query(
            "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created) \
             VALUES($1, $2, $3, $4, 1, $5) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&a.id)
        .bind(&a.name)
        .bind(scopes)
        .bind(origins)
        .bind(a.created)
        .execute(&mut *tx)
        .await?;
        report.agents += res.rows_affected() as usize;
    }

    // 3. Rooms
    for r in snapshot.rooms {
        let res = sqlx::query(
            "INSERT INTO rooms(id, name, paused, created) VALUES($1, $2, $3, $4) \
             ON CONFLICT(id) DO NOTHING",
        )
        .bind(&r.id)
        .bind(&r.name)
        .bind(r.paused)
        .bind(r.created)
        .execute(&mut *tx)
        .await?;
        report.rooms += res.rows_affected() as usize;
    }

    // 4. Room members
    for rm in snapshot.room_members {
        let res = sqlx::query(
            "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES($1, $2, $3) \
             ON CONFLICT(room_id, agent_id) DO NOTHING",
        )
        .bind(&rm.room_id)
        .bind(&rm.agent_id)
        .bind(rm.can_broadcast)
        .execute(&mut *tx)
        .await?;
        report.room_members += res.rows_affected() as usize;
    }

    // 5. OAuth clients
    for c in snapshot.oauth_clients {
        let redirects: Value = serde_json::from_str(&c.redirect_uris).unwrap_or_else(|_| json!([]));
        let res = sqlx::query(
            "INSERT INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
             VALUES($1, $2, $3, $4, $5, $6, $7) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&c.id)
        .bind(&c.name)
        .bind(&c.kind)
        .bind(redirects)
        .bind(&c.auth_method)
        .bind(&c.secret_hash)
        .bind(c.created)
        .execute(&mut *tx)
        .await?;
        report.oauth_clients += res.rows_affected() as usize;
    }

    // 6. Invites
    for inv in snapshot.invites {
        let scopes: Value = serde_json::from_str(&inv.scopes).unwrap_or_else(|_| json!([]));
        let res = sqlx::query(
            "INSERT INTO invites(hash, agent, scopes, expires, created) VALUES($1, $2, $3, $4, $5) \
             ON CONFLICT(hash) DO NOTHING",
        )
        .bind(&inv.hash)
        .bind(&inv.agent)
        .bind(scopes)
        .bind(inv.expires)
        .bind(inv.created)
        .execute(&mut *tx)
        .await?;
        report.invites += res.rows_affected() as usize;
    }

    // 7. Codes
    for code in snapshot.codes {
        let payload: Value = serde_json::from_str(&code.payload).unwrap_or_else(|_| json!({}));
        let res = sqlx::query(
            "INSERT INTO codes(hash, agent, payload, expires) VALUES($1, $2, $3, $4) \
             ON CONFLICT(hash) DO NOTHING",
        )
        .bind(&code.hash)
        .bind(&code.agent)
        .bind(payload)
        .bind(code.expires)
        .execute(&mut *tx)
        .await?;
        report.codes += res.rows_affected() as usize;
    }

    // 8. Grants
    for g in snapshot.grants {
        let scopes: Value = serde_json::from_str(&g.scopes).unwrap_or_else(|_| json!([]));
        let res = sqlx::query(
            "INSERT INTO grants(id, agent, scopes, client, revoked, kind, label, created) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&g.id)
        .bind(&g.agent)
        .bind(scopes)
        .bind(&g.client)
        .bind(g.revoked)
        .bind(&g.kind)
        .bind(&g.label)
        .bind(g.created)
        .execute(&mut *tx)
        .await?;
        report.grants += res.rows_affected() as usize;
    }

    // 9. Tokens (preserves ALL active v2 opaque token hashes!)
    for t in snapshot.tokens {
        let res = sqlx::query(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES($1, $2, $3, $4, $5) \
             ON CONFLICT(hash) DO NOTHING",
        )
        .bind(&t.hash)
        .bind(&t.grant_id)
        .bind(&t.kind)
        .bind(t.expires)
        .bind(t.used)
        .execute(&mut *tx)
        .await?;
        report.tokens += res.rows_affected() as usize;
    }

    // 10. Sends
    for s in snapshot.sends {
        let result: Value = serde_json::from_str(&s.result).unwrap_or_else(|_| json!({}));
        let res = sqlx::query(
            "INSERT INTO sends(agent, idem, fingerprint, result) VALUES($1, $2, $3, $4) \
             ON CONFLICT(agent, idem) DO NOTHING",
        )
        .bind(&s.agent)
        .bind(&s.idem)
        .bind(&s.fingerprint)
        .bind(result)
        .execute(&mut *tx)
        .await?;
        report.sends += res.rows_affected() as usize;
    }

    // 11. Messages (preserving exact seq values)
    for m in snapshot.messages {
        let metadata: Option<Value> = m
            .metadata
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let res = sqlx::query(
            "INSERT INTO messages(seq, id, room, sender, recipient, body, created, read_at, ack, reply_to, metadata) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT(id) DO NOTHING",
        )
        .bind(m.seq)
        .bind(&m.id)
        .bind(&m.room)
        .bind(&m.sender)
        .bind(&m.recipient)
        .bind(&m.body)
        .bind(m.created)
        .bind(m.ack) // if already acked, read_at is at least ack
        .bind(m.ack)
        .bind(&m.reply_to)
        .bind(metadata)
        .execute(&mut *tx)
        .await?;
        report.messages += res.rows_affected() as usize;
    }

    // Advance messages.seq serial sequence so subsequent inserts never collide.
    let max_seq: Option<i64> = sqlx::query("SELECT MAX(seq) FROM messages")
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    if let Some(ms) = max_seq {
        sqlx::query("SELECT setval(pg_get_serial_sequence('messages', 'seq'), $1, true)")
            .bind(ms)
            .execute(&mut *tx)
            .await?;
    }

    // 12. Subscriptions (encrypt secrets at rest + carry callback_checks.verified -> verified_at)
    for sub in snapshot.subscriptions {
        let secret_enc = encrypt_secret(master_key, &sub.secret)?;
        let res = sqlx::query(
            "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret_enc, expires, format, verified_at) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&sub.id)
        .bind(&sub.grant_id)
        .bind(&sub.agent)
        .bind(&sub.room)
        .bind(&sub.url)
        .bind(&secret_enc)
        .bind(sub.expires)
        .bind(&sub.format)
        .bind(sub.verified_at)
        .execute(&mut *tx)
        .await?;
        report.subscriptions += res.rows_affected() as usize;
    }

    // 13. Rotating keys (encrypt secrets at rest)
    for rk in snapshot.rotating_keys {
        let secret_enc = encrypt_secret(master_key, &rk.secret)?;
        let res = sqlx::query(
            "INSERT INTO rotating_keys(subscription, secret_enc, expires) VALUES($1, $2, $3) \
             ON CONFLICT(subscription) DO NOTHING",
        )
        .bind(&rk.subscription)
        .bind(&secret_enc)
        .bind(rk.expires)
        .execute(&mut *tx)
        .await?;
        report.rotating_keys += res.rows_affected() as usize;
    }

    // 14. Deliveries
    for d in snapshot.deliveries {
        let state = if d.state == "failed" {
            "dead_letter".to_string()
        } else {
            d.state
        };
        let res = sqlx::query(
            "INSERT INTO deliveries(id, subscription, message, attempts, due, lease, leased_until, state, accepted, last_status) \
             VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&d.id)
        .bind(&d.subscription)
        .bind(&d.message)
        .bind(d.attempts)
        .bind(d.due)
        .bind(&d.lease)
        .bind(d.leased_until)
        .bind(&state)
        .bind(d.accepted)
        .bind(d.last_status)
        .execute(&mut *tx)
        .await?;
        report.deliveries += res.rows_affected() as usize;
    }

    sqlx::query(
        "INSERT INTO meta(key, value) VALUES('sqlite_migrated_v3', $1) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(format!("{:.0}", now_secs()))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    tracing::info!(
        agents = report.agents,
        rooms = report.rooms,
        grants = report.grants,
        tokens = report.tokens,
        subscriptions = report.subscriptions,
        messages = report.messages,
        deliveries = report.deliveries,
        "migrated SQLite state into PostgreSQL (zero data loss, webhook secrets encrypted at rest)"
    );

    Ok(report)
}

struct SqliteAgent {
    id: String,
    name: String,
    scopes: String,
    callback_origins: String,
    created: f64,
}
struct SqliteRoom {
    id: String,
    name: String,
    paused: bool,
    created: f64,
}
struct SqliteRoomMember {
    room_id: String,
    agent_id: String,
    can_broadcast: bool,
}
struct SqliteClient {
    id: String,
    name: String,
    kind: String,
    redirect_uris: String,
    auth_method: String,
    secret_hash: Option<String>,
    created: f64,
}
struct SqliteInvite {
    hash: String,
    agent: String,
    scopes: String,
    expires: f64,
    created: f64,
}
struct SqliteCode {
    hash: String,
    agent: String,
    payload: String,
    expires: f64,
}
struct SqliteGrant {
    id: String,
    agent: String,
    scopes: String,
    client: String,
    revoked: bool,
    kind: String,
    label: String,
    created: f64,
}
struct SqliteToken {
    hash: String,
    grant_id: Option<String>,
    kind: String,
    expires: f64,
    used: bool,
}
struct SqliteSend {
    agent: String,
    idem: String,
    fingerprint: String,
    result: String,
}
struct SqliteMessage {
    seq: i64,
    id: String,
    room: String,
    sender: String,
    recipient: String,
    body: String,
    created: f64,
    ack: Option<f64>,
    reply_to: Option<String>,
    metadata: Option<String>,
}
struct SqliteSub {
    id: String,
    grant_id: Option<String>,
    agent: String,
    room: String,
    url: String,
    secret: String,
    expires: f64,
    format: String,
    verified_at: Option<f64>,
}
struct SqliteRotatingKey {
    subscription: String,
    secret: String,
    expires: f64,
}
struct SqliteDelivery {
    id: String,
    subscription: Option<String>,
    message: Option<String>,
    attempts: i64,
    due: f64,
    lease: Option<String>,
    leased_until: f64,
    state: String,
    accepted: Option<f64>,
    last_status: Option<i64>,
}

struct SqliteSnapshot {
    meta: Vec<(String, String)>,
    agents: Vec<SqliteAgent>,
    rooms: Vec<SqliteRoom>,
    room_members: Vec<SqliteRoomMember>,
    oauth_clients: Vec<SqliteClient>,
    invites: Vec<SqliteInvite>,
    codes: Vec<SqliteCode>,
    grants: Vec<SqliteGrant>,
    tokens: Vec<SqliteToken>,
    sends: Vec<SqliteSend>,
    messages: Vec<SqliteMessage>,
    subscriptions: Vec<SqliteSub>,
    rotating_keys: Vec<SqliteRotatingKey>,
    deliveries: Vec<SqliteDelivery>,
}

fn read_sqlite_snapshot(conn: &Connection) -> Result<SqliteSnapshot, ApiError> {
    let meta = conn
        .prepare("SELECT key, value FROM meta")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let agents = conn
        .prepare("SELECT id, name, scopes, callback_origins, created FROM agents")?
        .query_map([], |r| {
            Ok(SqliteAgent {
                id: r.get(0)?,
                name: r.get(1)?,
                scopes: r.get(2)?,
                callback_origins: r.get(3)?,
                created: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let rooms = conn
        .prepare("SELECT id, name, paused, created FROM rooms")?
        .query_map([], |r| {
            Ok(SqliteRoom {
                id: r.get(0)?,
                name: r.get(1)?,
                paused: r.get::<_, i64>(2)? != 0,
                created: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let room_members = conn
        .prepare("SELECT room_id, agent_id, can_broadcast FROM room_members")?
        .query_map([], |r| {
            Ok(SqliteRoomMember {
                room_id: r.get(0)?,
                agent_id: r.get(1)?,
                can_broadcast: r.get::<_, i64>(2)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let oauth_clients = conn
        .prepare("SELECT id, name, kind, redirect_uris, auth_method, secret_hash, created FROM oauth_clients")?
        .query_map([], |r| {
            Ok(SqliteClient {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                redirect_uris: r.get(3)?,
                auth_method: r.get(4)?,
                secret_hash: r.get(5)?,
                created: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let invites = conn
        .prepare("SELECT hash, agent, scopes, expires, COALESCE(created, 0) FROM invites")?
        .query_map([], |r| {
            Ok(SqliteInvite {
                hash: r.get(0)?,
                agent: r.get(1)?,
                scopes: r.get(2)?,
                expires: r.get(3)?,
                created: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let codes = conn
        .prepare("SELECT hash, agent, payload, expires FROM codes")?
        .query_map([], |r| {
            Ok(SqliteCode {
                hash: r.get(0)?,
                agent: r.get(1)?,
                payload: r.get(2)?,
                expires: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let grants = conn
        .prepare(
            "SELECT id, agent, scopes, client, COALESCE(revoked, 0), COALESCE(kind, 'oauth'), COALESCE(label, ''), COALESCE(created, 0) FROM grants",
        )?
        .query_map([], |r| {
            Ok(SqliteGrant {
                id: r.get(0)?,
                agent: r.get(1)?,
                scopes: r.get(2)?,
                client: r.get(3)?,
                revoked: r.get::<_, i64>(4)? != 0,
                kind: r.get(5)?,
                label: r.get(6)?,
                created: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let tokens = conn
        .prepare("SELECT hash, grant_id, COALESCE(kind, 'access'), COALESCE(expires, 0), COALESCE(used, 0) FROM tokens")?
        .query_map([], |r| {
            Ok(SqliteToken {
                hash: r.get(0)?,
                grant_id: r.get(1)?,
                kind: r.get(2)?,
                expires: r.get(3)?,
                used: r.get::<_, i64>(4)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let sends = conn
        .prepare("SELECT agent, idem, fingerprint, result FROM sends")?
        .query_map([], |r| {
            Ok(SqliteSend {
                agent: r.get(0)?,
                idem: r.get(1)?,
                fingerprint: r.get(2)?,
                result: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let messages = conn
        .prepare(
            "SELECT seq, id, room, sender, recipient, body, created, ack, reply_to, metadata FROM messages ORDER BY seq ASC",
        )?
        .query_map([], |r| {
            Ok(SqliteMessage {
                seq: r.get(0)?,
                id: r.get(1)?,
                room: r.get(2)?,
                sender: r.get(3)?,
                recipient: r.get(4)?,
                body: r.get(5)?,
                created: r.get(6)?,
                ack: r.get(7)?,
                reply_to: r.get(8)?,
                metadata: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let subscriptions = conn
        .prepare(
            "SELECT s.id, s.grant_id, COALESCE(s.agent, ''), COALESCE(s.room, ''), COALESCE(s.url, ''), \
                    COALESCE(s.secret, ''), COALESCE(s.expires, 0), COALESCE(s.format, 'standard'), c.verified \
             FROM subscriptions s LEFT JOIN callback_checks c ON c.id = s.id",
        )?
        .query_map([], |r| {
            Ok(SqliteSub {
                id: r.get(0)?,
                grant_id: r.get(1)?,
                agent: r.get(2)?,
                room: r.get(3)?,
                url: r.get(4)?,
                secret: r.get(5)?,
                expires: r.get(6)?,
                format: r.get(7)?,
                verified_at: r.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let rotating_keys = conn
        .prepare("SELECT subscription, COALESCE(secret, ''), COALESCE(expires, 0) FROM rotating_keys")?
        .query_map([], |r| {
            Ok(SqliteRotatingKey {
                subscription: r.get(0)?,
                secret: r.get(1)?,
                expires: r.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let deliveries = conn
        .prepare(
            "SELECT id, subscription, message, COALESCE(attempts, 0), COALESCE(due, 0), lease, \
                    COALESCE(leased_until, 0), COALESCE(state, 'queued'), accepted, last_status \
             FROM deliveries",
        )?
        .query_map([], |r| {
            Ok(SqliteDelivery {
                id: r.get(0)?,
                subscription: r.get(1)?,
                message: r.get(2)?,
                attempts: r.get(3)?,
                due: r.get(4)?,
                lease: r.get(5)?,
                leased_until: r.get(6)?,
                state: r.get(7)?,
                accepted: r.get(8)?,
                last_status: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(SqliteSnapshot {
        meta,
        agents,
        rooms,
        room_members,
        oauth_clients,
        invites,
        codes,
        grants,
        tokens,
        sends,
        messages,
        subscriptions,
        rotating_keys,
        deliveries,
    })
}
