use std::time::Duration;

use rand::RngCore;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};

use crate::crypto::derive_key_32;
use crate::types::ApiError;

const SCHEMA_STATEMENTS: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS meta(
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS agents(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
        callback_origins JSONB NOT NULL DEFAULT '[]'::jsonb,
        revocation_epoch BIGINT NOT NULL DEFAULT 1,
        created DOUBLE PRECISION NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS rooms(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        paused BOOLEAN NOT NULL DEFAULT FALSE,
        created DOUBLE PRECISION NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS room_members(
        room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
        agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        can_broadcast BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY(room_id, agent_id)
    )"#,
    r#"CREATE TABLE IF NOT EXISTS oauth_clients(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL,
        redirect_uris JSONB NOT NULL DEFAULT '[]'::jsonb,
        auth_method TEXT NOT NULL DEFAULT 'none',
        secret_hash TEXT,
        created DOUBLE PRECISION NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS invites(
        hash TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
        expires DOUBLE PRECISION NOT NULL,
        created DOUBLE PRECISION NOT NULL DEFAULT 0
    )"#,
    r#"CREATE TABLE IF NOT EXISTS codes(
        hash TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        payload JSONB NOT NULL,
        expires DOUBLE PRECISION NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS grants(
        id TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        scopes JSONB NOT NULL DEFAULT '[]'::jsonb,
        client TEXT NOT NULL,
        revoked BOOLEAN NOT NULL DEFAULT FALSE,
        kind TEXT NOT NULL DEFAULT 'oauth',
        label TEXT NOT NULL DEFAULT '',
        created DOUBLE PRECISION NOT NULL DEFAULT 0
    )"#,
    r#"CREATE TABLE IF NOT EXISTS tokens(
        hash TEXT PRIMARY KEY,
        grant_id TEXT REFERENCES grants(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        expires DOUBLE PRECISION NOT NULL,
        used BOOLEAN NOT NULL DEFAULT FALSE
    )"#,
    r#"CREATE TABLE IF NOT EXISTS sends(
        agent TEXT NOT NULL,
        idem TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        result JSONB NOT NULL,
        PRIMARY KEY(agent, idem)
    )"#,
    r#"CREATE TABLE IF NOT EXISTS messages(
        seq BIGSERIAL PRIMARY KEY,
        id TEXT UNIQUE NOT NULL,
        room TEXT NOT NULL,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        body TEXT NOT NULL,
        created DOUBLE PRECISION NOT NULL,
        read_at DOUBLE PRECISION,
        ack DOUBLE PRECISION,
        replied_at DOUBLE PRECISION,
        reply_to TEXT,
        metadata JSONB,
        wake_status TEXT,
        wake_latency_ms BIGINT
    )"#,
    r#"CREATE TABLE IF NOT EXISTS subscriptions(
        id TEXT PRIMARY KEY,
        grant_id TEXT REFERENCES grants(id) ON DELETE CASCADE,
        agent TEXT NOT NULL,
        room TEXT NOT NULL,
        url TEXT NOT NULL,
        secret_enc TEXT NOT NULL DEFAULT '',
        expires DOUBLE PRECISION NOT NULL,
        format TEXT NOT NULL DEFAULT 'standard',
        verified_at DOUBLE PRECISION
    )"#,
    r#"CREATE TABLE IF NOT EXISTS rotating_keys(
        subscription TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
        secret_enc TEXT NOT NULL,
        expires DOUBLE PRECISION NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS deliveries(
        id TEXT PRIMARY KEY,
        subscription TEXT REFERENCES subscriptions(id) ON DELETE CASCADE,
        message TEXT REFERENCES messages(id) ON DELETE CASCADE,
        attempts BIGINT NOT NULL DEFAULT 0,
        due DOUBLE PRECISION NOT NULL,
        lease TEXT,
        leased_until DOUBLE PRECISION NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'queued',
        accepted DOUBLE PRECISION,
        last_status BIGINT,
        last_error TEXT,
        latency_ms BIGINT
    )"#,
    r#"CREATE TABLE IF NOT EXISTS audit_log(
        id BIGSERIAL PRIMARY KEY,
        ts DOUBLE PRECISION NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        detail JSONB
    )"#,
    // Forward-compatible column additions
    r#"ALTER TABLE agents ADD COLUMN IF NOT EXISTS revocation_epoch BIGINT NOT NULL DEFAULT 1"#,
    r#"ALTER TABLE agents ADD COLUMN IF NOT EXISTS harness TEXT NOT NULL DEFAULT 'unknown'"#,
    r#"ALTER TABLE agents ADD COLUMN IF NOT EXISTS aliases JSONB NOT NULL DEFAULT '[]'::jsonb"#,
    r#"ALTER TABLE agents ADD COLUMN IF NOT EXISTS last_seen_at DOUBLE PRECISION"#,
    r#"ALTER TABLE rooms ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'dm'"#,
    r#"ALTER TABLE rooms ADD COLUMN IF NOT EXISTS goal TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE rooms ADD COLUMN IF NOT EXISTS wakes_paused BOOLEAN NOT NULL DEFAULT FALSE"#,
    r#"ALTER TABLE rooms ADD COLUMN IF NOT EXISTS approval_required BOOLEAN NOT NULL DEFAULT FALSE"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at DOUBLE PRECISION"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS replied_at DOUBLE PRECISION"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS wake_status TEXT"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS wake_latency_ms BIGINT"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS mentions JSONB NOT NULL DEFAULT '[]'::jsonb"#,
    r#"ALTER TABLE messages ADD COLUMN IF NOT EXISTS task_id TEXT"#,
    r#"ALTER TABLE subscriptions ADD COLUMN IF NOT EXISTS board_fanout BOOLEAN NOT NULL DEFAULT TRUE"#,
    r#"ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS last_error TEXT"#,
    r#"ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS latency_ms BIGINT"#,
    // Universal Agent Board tasks (single new table, optimistic version locking)
    r#"CREATE TABLE IF NOT EXISTS board_tasks(
        id TEXT PRIMARY KEY,
        board_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
        board_num INT NOT NULL,
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        assignee TEXT REFERENCES agents(id) ON DELETE SET NULL,
        link TEXT,
        version BIGINT NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL,
        UNIQUE(board_id, board_num)
    )"#,
    // Remote spawn queue + approval gate (powers phone/browser /board -> local AGY & Swarm execution)
    r#"CREATE TABLE IF NOT EXISTS board_spawns(
        id TEXT PRIMARY KEY,
        board_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
        requested_by TEXT NOT NULL,
        target TEXT NOT NULL DEFAULT 'auto',
        mode TEXT NOT NULL DEFAULT 'swarm',
        model TEXT NOT NULL DEFAULT 'gemini-helium-high',
        repo TEXT,
        prompt TEXT NOT NULL DEFAULT '',
        task_id TEXT,
        task_num INT,
        status TEXT NOT NULL DEFAULT 'queued',
        approved_by TEXT,
        claimed_by TEXT,
        conversation_id TEXT,
        result_summary TEXT,
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL
    )"#,
    // Indexes
    r#"CREATE INDEX IF NOT EXISTS idx_messages_inbox ON messages(recipient, seq)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_messages_room_seq ON messages(room, seq)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_messages_sender_created ON messages(sender, created)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(room, recipient, seq) WHERE ack IS NULL"#,
    r#"CREATE INDEX IF NOT EXISTS idx_board_tasks_board ON board_tasks(board_id, status, board_num)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_board_spawns_board ON board_spawns(board_id, created_at DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_deliveries_pending ON deliveries(state, due) WHERE state IN ('queued', 'leased')"#,
    r#"CREATE INDEX IF NOT EXISTS idx_deliveries_dead_letter ON deliveries(due DESC) WHERE state = 'dead_letter'"#,
    r#"CREATE INDEX IF NOT EXISTS idx_deliveries_message ON deliveries(message)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_deliveries_sub_state ON deliveries(subscription, state)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_subscriptions_active ON subscriptions(agent, room, expires)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_subscriptions_grant ON subscriptions(grant_id, room)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_grants_agent ON grants(agent, revoked)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_tokens_grant ON tokens(grant_id, kind)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC)"#,
];

pub async fn connect_and_init(database_url: &str) -> Result<PgPool, ApiError> {
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(300))
        .connect(database_url)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to connect to PostgreSQL");
            ApiError::internal(format!("failed to connect to PostgreSQL: {e}"))
        })?;

    for stmt in SCHEMA_STATEMENTS {
        sqlx::query(stmt).execute(&pool).await?;
    }

    Ok(pool)
}

pub async fn resolve_signing_key(
    pool: &PgPool,
    signing_secret: Option<&str>,
) -> Result<Vec<u8>, ApiError> {
    if let Some(secret) = signing_secret {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            return Ok(derive_key_32(trimmed).to_vec());
        }
    }

    if let Some(row) = sqlx::query("SELECT value FROM meta WHERE key = 'signing_key'")
        .fetch_optional(pool)
        .await?
    {
        let existing: String = row.get(0);
        if let Ok(bytes) = hex::decode(existing.trim()) {
            if bytes.len() == 32 {
                return Ok(bytes);
            }
        }
    }

    let mut random_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_key);
    let encoded = hex::encode(random_key);

    sqlx::query(
        "INSERT INTO meta(key, value) VALUES('signing_key', $1) ON CONFLICT(key) DO NOTHING",
    )
    .bind(&encoded)
    .execute(pool)
    .await?;

    let row = sqlx::query("SELECT value FROM meta WHERE key = 'signing_key'")
        .fetch_one(pool)
        .await?;
    let persisted: String = row.get(0);
    hex::decode(persisted.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| ApiError::internal("corrupt signing_key in meta table"))
}

pub async fn resolve_master_key(
    pool: &PgPool,
    master_key_env: Option<&str>,
    signing_key: &[u8],
) -> Result<[u8; 32], ApiError> {
    if let Some(secret) = master_key_env {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            return Ok(derive_key_32(trimmed));
        }
    }

    if let Some(row) = sqlx::query("SELECT value FROM meta WHERE key = 'master_key'")
        .fetch_optional(pool)
        .await?
    {
        let existing: String = row.get(0);
        if let Ok(bytes) = hex::decode(existing.trim()) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return Ok(arr);
            }
        }
    }

    // Fallback when CLANKER_MASTER_KEY is unset (e.g. local dev): derive deterministically
    // from signing_key with domain separation so replicas still agree.
    let mut material = String::from("clankernet-v3-master-key:");
    material.push_str(&hex::encode(signing_key));
    let derived = derive_key_32(&material);
    sqlx::query(
        "INSERT INTO meta(key, value) VALUES('master_key', $1) ON CONFLICT(key) DO NOTHING",
    )
    .bind(hex::encode(derived))
    .execute(pool)
    .await?;

    Ok(derived)
}
