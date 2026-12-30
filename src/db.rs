use std::collections::HashSet;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::now_secs;
use crate::types::{ApiError, SCOPES};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scopes TEXT NOT NULL,
    callback_origins TEXT NOT NULL DEFAULT '[]',
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS rooms(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    paused INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS room_members(
    room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    can_broadcast INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(room_id, agent_id)
);

CREATE TABLE IF NOT EXISTS oauth_clients(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT 'none',
    secret_hash TEXT,
    created REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS invites(
    hash TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    scopes TEXT NOT NULL,
    expires REAL NOT NULL,
    created REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS codes(
    hash TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    payload TEXT NOT NULL,
    expires REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS grants(
    id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    scopes TEXT NOT NULL,
    client TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'oauth',
    label TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tokens(
    hash TEXT PRIMARY KEY,
    grant_id TEXT REFERENCES grants(id),
    kind TEXT,
    expires REAL,
    used INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sends(
    agent TEXT,
    idem TEXT,
    fingerprint TEXT,
    result TEXT,
    PRIMARY KEY(agent, idem)
);

CREATE TABLE IF NOT EXISTS messages(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE,
    room TEXT,
    sender TEXT,
    recipient TEXT,
    body TEXT,
    created REAL,
    ack REAL,
    reply_to TEXT,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS subscriptions(
    id TEXT PRIMARY KEY,
    grant_id TEXT REFERENCES grants(id),
    agent TEXT,
    room TEXT,
    url TEXT,
    secret TEXT,
    expires REAL,
    format TEXT NOT NULL DEFAULT 'standard'
);

CREATE TABLE IF NOT EXISTS deliveries(
    id TEXT PRIMARY KEY,
    subscription TEXT REFERENCES subscriptions(id),
    message TEXT REFERENCES messages(id),
    attempts INTEGER DEFAULT 0,
    due REAL,
    lease TEXT,
    leased_until REAL DEFAULT 0,
    state TEXT DEFAULT 'queued',
    accepted REAL,
    last_status INTEGER
);

CREATE TABLE IF NOT EXISTS callback_checks(
    id TEXT PRIMARY KEY,
    verified REAL
);

CREATE TABLE IF NOT EXISTS rotating_keys(
    subscription TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
    secret TEXT,
    expires REAL
);

CREATE TABLE IF NOT EXISTS paused_rooms(
    room TEXT PRIMARY KEY
);

CREATE TRIGGER IF NOT EXISTS revoke_subscriptions AFTER UPDATE OF revoked ON grants
WHEN NEW.revoked=1 BEGIN
    UPDATE subscriptions SET expires=0 WHERE grant_id=NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS cancel_subscriptions AFTER UPDATE OF expires ON subscriptions
WHEN NEW.expires=0 BEGIN
    DELETE FROM rotating_keys WHERE subscription=NEW.id;
    UPDATE subscriptions SET secret='' WHERE id=NEW.id;
    UPDATE deliveries SET state='failed' WHERE subscription=NEW.id AND state='queued';
END;
"#;

const INDEX_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS inbox ON messages(recipient, seq);
CREATE INDEX IF NOT EXISTS messages_room_seq ON messages(room, seq);
CREATE INDEX IF NOT EXISTS messages_sender_created ON messages(sender, created);
CREATE INDEX IF NOT EXISTS messages_unread ON messages(room, recipient, seq) WHERE ack IS NULL;
CREATE INDEX IF NOT EXISTS pending ON deliveries(state, due);
CREATE INDEX IF NOT EXISTS deliveries_message ON deliveries(message);
CREATE INDEX IF NOT EXISTS delivery_subscription ON deliveries(subscription, state);
CREATE INDEX IF NOT EXISTS subscription_grant ON subscriptions(grant_id, room);
CREATE INDEX IF NOT EXISTS subscriptions_active ON subscriptions(agent, room, expires);
CREATE INDEX IF NOT EXISTS grants_agent ON grants(agent, revoked);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(grant_id, kind);
"#;

const MAX_READ_CONNS: usize = 4;

fn configure_conn(conn: &Connection, read_only: bool) -> Result<(), ApiError> {
    conn.busy_timeout(Duration::from_secs(10))?;
    if read_only {
        conn.execute_batch(
            "PRAGMA query_only=ON;\n\
             PRAGMA temp_store=MEMORY;\n\
             PRAGMA cache_size=-16000;\n\
             PRAGMA mmap_size=67108864;",
        )?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;\n\
             PRAGMA foreign_keys=ON;\n\
             PRAGMA synchronous=NORMAL;\n\
             PRAGMA temp_store=MEMORY;\n\
             PRAGMA cache_size=-16000;\n\
             PRAGMA mmap_size=67108864;",
        )?;
    }
    Ok(())
}

/// Persistent zero-dependency SQLite WAL connection pool:
/// 1 dedicated writer connection + up to `MAX_READ_CONNS` concurrent read-only WAL connections.
/// Eliminates per-request `Connection::open`, schema re-parsing, and repeated PRAGMAs while
/// preserving full prepared statement caching (`prepare_cached`).
pub struct DbPool {
    path: PathBuf,
    writer: Mutex<Connection>,
    readers: Mutex<Vec<Connection>>,
}

pub struct ReadGuard<'a> {
    pool: &'a DbPool,
    conn: Option<Connection>,
}

impl Deref for ReadGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("reader connection present")
    }
}

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if let Ok(mut readers) = self.pool.readers.lock() {
                if readers.len() < MAX_READ_CONNS {
                    readers.push(conn);
                }
            }
        }
    }
}

impl DbPool {
    pub fn open(path: &Path) -> Result<Self, ApiError> {
        let writer = open_conn(path)?;
        let mut readers = Vec::with_capacity(2);
        if let Ok(r) = open_read_conn(path) {
            readers.push(r);
        }
        Ok(Self {
            path: path.to_path_buf(),
            writer: Mutex::new(writer),
            readers: Mutex::new(readers),
        })
    }

    pub fn read(&self) -> Result<ReadGuard<'_>, ApiError> {
        let conn = {
            let mut guard = self
                .readers
                .lock()
                .map_err(|_| ApiError::internal("reader pool mutex poisoned"))?;
            guard.pop()
        };
        let conn = match conn {
            Some(c) => c,
            None => open_read_conn(&self.path)?,
        };
        Ok(ReadGuard {
            pool: self,
            conn: Some(conn),
        })
    }

    pub fn write<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T, ApiError>) -> Result<T, ApiError> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| ApiError::internal("writer connection mutex poisoned"))?;
        f(&mut guard)
    }
}

fn open_read_conn(path: &Path) -> Result<Connection, ApiError> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_conn(&conn, true)?;
    Ok(conn)
}

pub fn open_conn(path: &Path) -> Result<Connection, ApiError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                tracing::error!(error = %e, path = %parent.display(), "failed to create database directory");
                ApiError::internal("failed to create database directory")
            })?;
        }
    }

    let conn = Connection::open(path)?;
    configure_conn(&conn, false)?;
    Ok(conn)
}

fn tighten_db_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
}

pub fn init_and_migrate(path: &Path, signing_secret: Option<&str>) -> Result<Vec<u8>, ApiError> {
    let conn = open_conn(path)?;
    tighten_db_permissions(path);
    conn.execute_batch(SCHEMA_SQL)?;

    // Safe column upgrades for pre-v2 databases.
    ensure_column(&conn, "invites", "created", "REAL NOT NULL DEFAULT 0")?;
    ensure_column(&conn, "grants", "kind", "TEXT NOT NULL DEFAULT 'oauth'")?;
    ensure_column(&conn, "grants", "label", "TEXT NOT NULL DEFAULT ''")?;
    ensure_column(&conn, "grants", "created", "REAL NOT NULL DEFAULT 0")?;
    ensure_column(&conn, "messages", "reply_to", "TEXT")?;
    ensure_column(&conn, "messages", "metadata", "TEXT")?;
    ensure_column(
        &conn,
        "subscriptions",
        "format",
        "TEXT NOT NULL DEFAULT 'standard'",
    )?;
    ensure_column(&conn, "deliveries", "last_status", "INTEGER")?;

    conn.execute_batch(INDEX_SQL)?;

    migrate_legacy_grok_isolated_v1(&conn, path)?;
    migrate_legacy_config_json(&conn, path)?;

    // Always keep paused_rooms synced into rooms.paused (safe & idempotent).
    conn.execute(
        "UPDATE rooms SET paused = 1 WHERE id IN (SELECT room FROM paused_rooms)",
        [],
    )?;

    let signing_key = resolve_signing_key(&conn, signing_secret)?;
    Ok(signing_key)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, ApiError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 LIMIT 1",
            params![table],
            |row| row.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, ApiError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info(\"{table}\")"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for r in rows {
        cols.insert(r?);
    }
    Ok(cols)
}

fn ensure_column(conn: &Connection, table: &str, col: &str, ddl: &str) -> Result<(), ApiError> {
    let cols = table_columns(conn, table)?;
    if !cols.contains(col) {
        conn.execute(&format!("ALTER TABLE \"{table}\" ADD COLUMN \"{col}\" {ddl}"), [])?;
    }
    Ok(())
}

fn migrate_legacy_grok_isolated_v1(conn: &Connection, db_path: &Path) -> Result<(), ApiError> {
    let has_grok_clients = table_exists(conn, "grok_clients")?;
    let has_marker = db_path
        .parent()
        .map(|p| p.join("grok-isolated-v1").exists())
        .unwrap_or(false);
    let agents_empty: i64 = conn.query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
    let has_tb3_or_clanker_grant = if agents_empty == 0 {
        conn.query_row(
            "SELECT 1 FROM grants WHERE agent IN ('theobert-matthews-iii', 'clanker') LIMIT 1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .is_some()
    } else {
        false
    };

    if !(has_grok_clients || has_marker || has_tb3_or_clanker_grant) {
        return Ok(());
    }

    let now = now_secs();
    let all_scopes_json = serde_json::to_string(&SCOPES).unwrap_or_else(|_| "[]".into());
    let clanker_origins = json!(["https://connectors.api.openai.com"]).to_string();

    conn.execute(
        "INSERT OR IGNORE INTO agents(id, name, scopes, callback_origins, created) \
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params!["clanker", "Clanker", all_scopes_json, clanker_origins, now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO agents(id, name, scopes, callback_origins, created) \
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params!["theobert-matthews-iii", "TB3", all_scopes_json, "[]", now],
    )?;

    conn.execute(
        "INSERT OR IGNORE INTO rooms(id, name, paused, created) VALUES(?1, ?2, 0, ?3)",
        params!["clanker-theobert", "Clanker & TB3", now],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO room_members(room_id, agent_id, can_broadcast) VALUES(?1, ?2, 0)",
        params!["clanker-theobert", "clanker"],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO room_members(room_id, agent_id, can_broadcast) VALUES(?1, ?2, 0)",
        params!["clanker-theobert", "theobert-matthews-iii"],
    )?;

    if has_grok_clients {
        let mut stmt = conn.prepare("SELECT id, redirect FROM grok_clients")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, redirect) = row?;
            let redirects_vec: Vec<String> = if redirect.trim_start().starts_with('[') {
                serde_json::from_str(&redirect).unwrap_or_else(|_| vec![redirect.clone()])
            } else if redirect.is_empty() {
                Vec::new()
            } else {
                vec![redirect]
            };
            let redirects_json = serde_json::to_string(&redirects_vec).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT OR IGNORE INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
                 VALUES(?1, '', 'dcr', ?2, 'none', NULL, ?3)",
                params![id, redirects_json, now],
            )?;
        }
    }

    conn.execute(
        "INSERT OR IGNORE INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
         VALUES(?1, ?2, 'cimd', ?3, 'none', NULL, ?4)",
        params![
            "https://chatgpt.com/oauth/client.json",
            "ChatGPT",
            json!(["https://chatgpt.com/connector_platform_oauth_redirect"]).to_string(),
            now
        ],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
         VALUES(?1, ?2, 'static', ?3, 'none', NULL, ?4)",
        params![
            "grok-theobert-public",
            "Grok (TB3)",
            json!(["https://www.cursor.com/agents/mcp/oauth/callback"]).to_string(),
            now
        ],
    )?;

    conn.execute(
        "UPDATE rooms SET paused = 1 WHERE id IN (SELECT room FROM paused_rooms)",
        [],
    )?;

    tracing::info!(
        has_grok_clients,
        has_marker,
        has_tb3_or_clanker_grant,
        "migrated legacy grok-isolated-v1 metadata into v2 tables (zero data loss)"
    );
    Ok(())
}

fn migrate_legacy_config_json(conn: &Connection, db_path: &Path) -> Result<(), ApiError> {
    let already_migrated: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'migrated_config_json'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if already_migrated.is_some() {
        return Ok(());
    }

    let Some(db_dir) = db_path.parent() else {
        return Ok(());
    };
    let config_path = db_dir.join("config.json");
    if !config_path.exists() {
        return Ok(());
    }

    let raw = match std::fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, path = %config_path.display(), "failed reading legacy config.json");
            return Ok(());
        }
    };
    let cfg: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, path = %config_path.display(), "invalid JSON in legacy config.json");
            return Ok(());
        }
    };

    let now = now_secs();
    let is_cimd = cfg.get("cimd").and_then(Value::as_bool).unwrap_or(false);

    // Collect optional <room>.labels display names: [host_name, guest_name]
    let mut agent_labels: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut room_labels: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(rooms_obj) = cfg.get("rooms").and_then(Value::as_object) {
        for (room_id, room_val) in rooms_obj {
            let labels_path = db_dir.join(format!("{room_id}.labels"));
            if !labels_path.exists() {
                continue;
            }
            if let Ok(label_raw) = std::fs::read_to_string(&labels_path) {
                if let Ok(arr) = serde_json::from_str::<Vec<String>>(&label_raw) {
                    if arr.len() >= 2 {
                        room_labels.insert(room_id.clone(), format!("{} & {}", arr[0], arr[1]));
                        if let Some(members) = room_val.get("members").and_then(Value::as_array) {
                            if let Some(m0) = members.first().and_then(Value::as_str) {
                                agent_labels.insert(m0.to_string(), arr[0].clone());
                            }
                            if let Some(m1) = members.get(1).and_then(Value::as_str) {
                                agent_labels.insert(m1.to_string(), arr[1].clone());
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(agents_obj) = cfg.get("agents").and_then(Value::as_object) {
        for (agent_id, val) in agents_obj {
            let scopes: Vec<String> = val
                .get("scopes")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_else(|| SCOPES.iter().map(|s| (*s).to_string()).collect());
            let origins: Vec<String> = val
                .get("callback_origins")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let name = agent_labels
                .get(agent_id)
                .cloned()
                .unwrap_or_else(|| agent_id.clone());
            conn.execute(
                "INSERT OR IGNORE INTO agents(id, name, scopes, callback_origins, created) \
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    agent_id,
                    name,
                    serde_json::to_string(&scopes).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&origins).unwrap_or_else(|_| "[]".into()),
                    now
                ],
            )?;
        }
    }

    if let Some(rooms_obj) = cfg.get("rooms").and_then(Value::as_object) {
        for (room_id, val) in rooms_obj {
            let name = room_labels
                .get(room_id)
                .cloned()
                .unwrap_or_else(|| room_id.clone());
            conn.execute(
                "INSERT OR IGNORE INTO rooms(id, name, paused, created) VALUES(?1, ?2, 0, ?3)",
                params![room_id, name, now],
            )?;
            let broadcast_set: HashSet<String> = val
                .get("broadcast_senders")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(members) = val.get("members").and_then(Value::as_array) {
                for m in members.iter().filter_map(Value::as_str) {
                    let can_b = if broadcast_set.contains(m) { 1i64 } else { 0i64 };
                    conn.execute(
                        "INSERT OR IGNORE INTO room_members(room_id, agent_id, can_broadcast) \
                         VALUES(?1, ?2, ?3)",
                        params![room_id, m, can_b],
                    )?;
                }
            }
        }
    }

    if let Some(clients_obj) = cfg.get("clients").and_then(Value::as_object) {
        for (client_id, val) in clients_obj {
            let redirects: Vec<String> = val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let kind = if is_cimd && client_id.starts_with("https://") {
                "cimd"
            } else {
                "static"
            };
            conn.execute(
                "INSERT OR IGNORE INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
                 VALUES(?1, '', ?2, ?3, 'none', NULL, ?4)",
                params![
                    client_id,
                    kind,
                    serde_json::to_string(&redirects).unwrap_or_else(|_| "[]".into()),
                    now
                ],
            )?;
        }
    }

    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES('migrated_config_json', '1')",
        [],
    )?;
    tracing::info!(path = %config_path.display(), "migrated legacy config.json into v2 tables");
    Ok(())
}

fn resolve_signing_key(conn: &Connection, signing_secret: Option<&str>) -> Result<Vec<u8>, ApiError> {
    if let Some(secret) = signing_secret {
        let trimmed = secret.trim();
        if !trimmed.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(trimmed.as_bytes());
            return Ok(hasher.finalize().to_vec());
        }
    }

    if let Some(existing) = conn
        .query_row("SELECT value FROM meta WHERE key = 'signing_key'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        if let Ok(bytes) = hex::decode(existing.trim()) {
            if bytes.len() == 32 {
                return Ok(bytes);
            }
        }
    }

    let mut random_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_key);
    let encoded = hex::encode(random_key);
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES('signing_key', ?1)",
        params![encoded],
    )?;

    // Re-read so concurrent boots agree on the persisted key.
    let persisted: String = conn.query_row(
        "SELECT value FROM meta WHERE key = 'signing_key'",
        [],
        |r| r.get(0),
    )?;
    hex::decode(persisted.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| ApiError::internal("corrupt signing_key in meta table"))
}
