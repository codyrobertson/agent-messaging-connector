use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::crypto::{canonical_json, constant_time_eq, fresh_token, now_secs, sha256_hex, validate_id};
use crate::db::{self, DbPool};
use crate::types::{
    AckResult, AgentRecord, ApiError, AuthGrant, DeliveryStatus, InboxResult, MemberSummary,
    MessageItem, OAuthClient, PendingDelivery, ReceiptResult, RoomRecord, RoomView, SendResult,
    SentMessageRef, ServerConfig, SubscriptionResult, ACCESS_TOKEN_TTL, AUTH_CODE_TTL,
    DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL, MAX_BODY_BYTES, MAX_SUBSCRIPTIONS_PER_AGENT,
    RATE_LIMIT_MSGS_PER_MIN, REFRESH_TOKEN_TTL, SCOPES,
};
use crate::webhooks;

const MAX_METADATA_BYTES: usize = 8_192;
const MAX_SUBSCRIPTION_TTL: i64 = 2_592_000; // 30 days
const ROTATING_KEY_GRACE_SECS: f64 = 3_600.0; // 1 hour
const DELIVERY_LEASE_SECS: f64 = 30.0;
const DELIVERY_MAX_ATTEMPTS: i64 = 5;
const RETRY_DELAYS_SECS: [f64; 5] = [1.0, 3.0, 10.0, 30.0, 60.0];

struct RelayInner {
    public_url: String,
    db_path: PathBuf,
    pool: DbPool,
    egress_client: reqwest::Client,
    development: bool,
    admin_hash: Option<String>,
    signing_key: Vec<u8>,
    wake_notify: Arc<Notify>,
}

#[derive(Clone)]
pub struct Relay {
    inner: Arc<RelayInner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperatorWebhookConfig {
    agent: String,
    room: String,
    url: String,
    secret: String,
    format: String,
}

impl Relay {
    pub fn open(config: ServerConfig) -> Result<Self, ApiError> {
        let signing_key = db::init_and_migrate(&config.db_path, config.signing_secret.as_deref())?;
        let pool = DbPool::open(&config.db_path)?;
        let egress_client = webhooks::build_egress_client(config.development)?;
        let public_url = config.public_url.trim_end_matches('/').to_string();
        let admin_hash = config
            .admin_hash
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        Ok(Self {
            inner: Arc::new(RelayInner {
                public_url,
                db_path: config.db_path,
                pool,
                egress_client,
                development: config.development,
                admin_hash,
                signing_key,
                wake_notify: Arc::new(Notify::new()),
            }),
        })
    }

    pub fn public_url(&self) -> &str {
        &self.inner.public_url
    }

    pub fn development(&self) -> bool {
        self.inner.development
    }

    pub fn signing_key(&self) -> &[u8] {
        &self.inner.signing_key
    }

    pub fn wake_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.inner.wake_notify)
    }

    pub fn egress_client(&self) -> &reqwest::Client {
        &self.inner.egress_client
    }

    pub fn db(&self) -> Result<Connection, ApiError> {
        db::open_conn(&self.inner.db_path)
    }

    pub fn has_admin(&self) -> bool {
        self.inner.admin_hash.is_some()
    }

    pub fn verify_admin(&self, token: &str) -> Result<(), ApiError> {
        let Some(expected) = self.inner.admin_hash.as_deref() else {
            return Err(ApiError::not_found("admin_disabled", "admin interface is disabled"));
        };
        let actual = sha256_hex(token.trim());
        if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            return Err(ApiError::unauthorized("invalid_token", "invalid admin token"));
        }
        Ok(())
    }

    pub fn health_check(&self) -> Result<(), ApiError> {
        let conn = self.inner.pool.read()?;
        let mut stmt = conn.prepare_cached("SELECT 1")?;
        let _: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Agent / Room / OAuth Client CRUD
    // -------------------------------------------------------------------------

    pub fn upsert_agent(
        &self,
        id: &str,
        name: Option<&str>,
        scopes: Option<Vec<String>>,
        callback_origins: Option<Vec<String>>,
    ) -> Result<AgentRecord, ApiError> {
        validate_id(id, "agent id")?;
        let conn = self.db()?;
        let now = now_secs();

        let existing: Option<(String, String, String, f64)> = conn
            .query_row(
                "SELECT name, scopes, callback_origins, created FROM agents WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (final_name, final_scopes, final_origins, created) = match existing {
            Some((old_name, old_scopes, old_origins, old_created)) => {
                let n = name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or(old_name);
                let sc = match scopes {
                    Some(s) => normalize_scopes(Some(s))?,
                    None => parse_string_vec(&old_scopes),
                };
                let orig = match callback_origins {
                    Some(o) => o,
                    None => parse_string_vec(&old_origins),
                };
                (n, sc, orig, old_created)
            }
            None => {
                let n = name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(id)
                    .to_string();
                let sc = normalize_scopes(scopes)?;
                let orig = callback_origins.unwrap_or_default();
                (n, sc, orig, now)
            }
        };

        conn.execute(
            "INSERT INTO agents(id, name, scopes, callback_origins, created) \
             VALUES(?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, scopes=excluded.scopes, callback_origins=excluded.callback_origins",
            params![
                id,
                final_name,
                serde_json::to_string(&final_scopes).unwrap_or_else(|_| "[]".into()),
                serde_json::to_string(&final_origins).unwrap_or_else(|_| "[]".into()),
                created
            ],
        )?;

        Ok(AgentRecord {
            id: id.to_string(),
            name: final_name,
            scopes: final_scopes,
            callback_origins: final_origins,
            created,
        })
    }

    pub fn create_room(
        &self,
        id: &str,
        name: Option<&str>,
        members: &[String],
        broadcast_senders: &[String],
    ) -> Result<RoomRecord, ApiError> {
        validate_id(id, "room id")?;
        if members.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_request",
                "room must have at least one member",
            ));
        }
        for m in members {
            validate_id(m, "member agent id")?;
        }
        for b in broadcast_senders {
            if !members.contains(b) {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    format!("broadcast sender '{b}' must be a member of the room"),
                ));
            }
        }

        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_secs();
        let display_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id)
            .to_string();

        tx.execute(
            "INSERT INTO rooms(id, name, paused, created) VALUES(?1, ?2, 0, ?3) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name",
            params![id, display_name, now],
        )?;

        let all_scopes_json = serde_json::to_string(&SCOPES).unwrap_or_else(|_| "[]".into());
        for m in members {
            tx.execute(
                "INSERT OR IGNORE INTO agents(id, name, scopes, callback_origins, created) \
                 VALUES(?1, ?1, ?2, '[]', ?3)",
                params![m, all_scopes_json, now],
            )?;
            let can_b = if broadcast_senders.contains(m) { 1i64 } else { 0i64 };
            tx.execute(
                "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(room_id, agent_id) DO UPDATE SET can_broadcast=excluded.can_broadcast",
                params![id, m, can_b],
            )?;
        }

        let (paused_int, created): (i64, f64) = tx.query_row(
            "SELECT paused, created FROM rooms WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.commit()?;

        Ok(RoomRecord {
            id: id.to_string(),
            name: display_name,
            paused: paused_int != 0,
            created,
        })
    }

    pub fn add_member(&self, room_id: &str, agent_id: &str, can_broadcast: bool) -> Result<(), ApiError> {
        validate_id(room_id, "room id")?;
        validate_id(agent_id, "agent id")?;
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let room_exists: Option<i64> = tx
            .query_row("SELECT 1 FROM rooms WHERE id = ?1", params![room_id], |r| r.get(0))
            .optional()?;
        if room_exists.is_none() {
            return Err(ApiError::not_found("room_not_found", format!("room '{room_id}' does not exist")));
        }

        let now = now_secs();
        let all_scopes_json = serde_json::to_string(&SCOPES).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "INSERT OR IGNORE INTO agents(id, name, scopes, callback_origins, created) \
             VALUES(?1, ?1, ?2, '[]', ?3)",
            params![agent_id, all_scopes_json, now],
        )?;
        tx.execute(
            "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES(?1, ?2, ?3) \
             ON CONFLICT(room_id, agent_id) DO UPDATE SET can_broadcast=excluded.can_broadcast",
            params![room_id, agent_id, if can_broadcast { 1i64 } else { 0i64 }],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn remove_member(&self, room_id: &str, agent_id: &str) -> Result<(), ApiError> {
        let conn = self.db()?;
        conn.execute(
            "DELETE FROM room_members WHERE room_id = ?1 AND agent_id = ?2",
            params![room_id, agent_id],
        )?;
        Ok(())
    }

    pub fn set_paused(&self, room_id: &str, paused: bool) -> Result<(), ApiError> {
        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE rooms SET paused = ?1 WHERE id = ?2",
                params![if paused { 1i64 } else { 0i64 }, room_id],
            )?;
            if changed == 0 {
                return Err(ApiError::not_found(
                    "room_not_found",
                    format!("room '{room_id}' does not exist"),
                ));
            }
            if paused {
                tx.execute(
                    "INSERT OR IGNORE INTO paused_rooms(room) VALUES(?1)",
                    params![room_id],
                )?;
            } else {
                tx.execute("DELETE FROM paused_rooms WHERE room = ?1", params![room_id])?;
            }
            tx.commit()?;
            Ok(())
        })?;
        if !paused {
            self.inner.wake_notify.notify_one();
        }
        Ok(())
    }

    pub fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, ApiError> {
        let conn = self.inner.pool.read()?;
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, kind, redirect_uris, auth_method, secret_hash, created \
             FROM oauth_clients WHERE id = ?1",
        )?;
        let row = stmt
            .query_row(params![client_id], |r| {
                Ok(OAuthClient {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    redirect_uris: parse_string_vec(&r.get::<_, String>(3)?),
                    auth_method: r.get(4)?,
                    secret_hash: r.get(5)?,
                    created: r.get(6)?,
                })
            })
            .optional()?;
        Ok(row)
    }

    pub fn save_oauth_client(&self, client: &OAuthClient) -> Result<(), ApiError> {
        self.inner.pool.write(|conn| {
            let mut stmt = conn.prepare_cached(
                "INSERT INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(id) DO UPDATE SET \
                   name=excluded.name, \
                   kind=excluded.kind, \
                   redirect_uris=excluded.redirect_uris, \
                   auth_method=excluded.auth_method, \
                   secret_hash=COALESCE(excluded.secret_hash, oauth_clients.secret_hash)",
            )?;
            stmt.execute(params![
                client.id,
                client.name,
                client.kind,
                serde_json::to_string(&client.redirect_uris).unwrap_or_else(|_| "[]".into()),
                client.auth_method,
                client.secret_hash,
                client.created
            ])?;
            Ok(())
        })
    }

    // -------------------------------------------------------------------------
    // Invites, Direct Tokens & Revocation
    // -------------------------------------------------------------------------

    pub fn create_invite(
        &self,
        agent: &str,
        scopes: Option<Vec<String>>,
        ttl: i64,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        let ttl = if ttl <= 0 { DEFAULT_INVITE_TTL } else { ttl.min(30 * 86_400) };
        let conn = self.db()?;

        let agent_scopes: Option<String> = conn
            .query_row("SELECT scopes FROM agents WHERE id = ?1", params![agent], |r| r.get(0))
            .optional()?;
        let allowed_scopes = match agent_scopes {
            Some(s) => parse_string_vec(&s),
            None => {
                return Err(ApiError::not_found(
                    "agent_not_found",
                    format!("agent '{agent}' does not exist"),
                ));
            }
        };

        let granted = match scopes {
            Some(req) if !req.is_empty() => {
                let norm = normalize_scopes(Some(req))?;
                for s in &norm {
                    if !allowed_scopes.contains(s) {
                        return Err(ApiError::bad_request(
                            "invalid_scope",
                            format!("scope '{s}' is not enabled for agent '{agent}'"),
                        ));
                    }
                }
                norm
            }
            _ => allowed_scopes,
        };

        let invitation = fresh_token();
        let now = now_secs();
        let expires = now + ttl as f64;
        conn.execute(
            "INSERT INTO invites(hash, agent, scopes, expires, created) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                sha256_hex(&invitation),
                agent,
                serde_json::to_string(&granted).unwrap_or_else(|_| "[]".into()),
                expires,
                now
            ],
        )?;

        Ok(json!({
            "invitation": invitation,
            "agent": agent,
            "scopes": granted,
            "expires_in": ttl,
        }))
    }

    pub fn bootstrap_invite_hash(
        &self,
        agent: &str,
        sha256_hash: &str,
        ttl: i64,
    ) -> Result<(), ApiError> {
        validate_id(agent, "agent id")?;
        let hash = sha256_hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "bootstrap invite hash must be 64 hexadecimal characters (SHA-256)",
            ));
        }
        let ttl = if ttl <= 0 { DEFAULT_INVITE_TTL } else { ttl.min(30 * 86_400) };

        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let meta_key = format!("bootstrap_invite:{agent}");
        let prev_hash: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = ?1", params![meta_key], |r| r.get(0))
            .optional()?;
        if prev_hash.as_deref() == Some(hash.as_str()) {
            return Ok(());
        }

        let has_active_grant: bool = tx
            .query_row(
                "SELECT 1 FROM grants WHERE agent = ?1 AND revoked = 0 LIMIT 1",
                params![agent],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if has_active_grant {
            return Ok(());
        }

        if let Some(old) = prev_hash {
            tx.execute("DELETE FROM invites WHERE hash = ?1", params![old])?;
        }

        let now = now_secs();
        let all_scopes_json = serde_json::to_string(&SCOPES).unwrap_or_else(|_| "[]".into());
        let scopes_json: String = tx
            .query_row("SELECT scopes FROM agents WHERE id = ?1", params![agent], |r| r.get(0))
            .optional()?
            .unwrap_or(all_scopes_json);

        tx.execute(
            "INSERT OR REPLACE INTO invites(hash, agent, scopes, expires, created) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![hash, agent, scopes_json, now + ttl as f64, now],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
            params![meta_key, hash],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn create_direct_token(
        &self,
        agent: &str,
        scopes: Option<Vec<String>>,
        ttl: i64,
        label: &str,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        let ttl = if ttl <= 0 { DEFAULT_TOKEN_TTL } else { ttl.min(365 * 86_400) };

        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now_secs();

        let agent_scopes: Option<String> = tx
            .query_row("SELECT scopes FROM agents WHERE id = ?1", params![agent], |r| r.get(0))
            .optional()?;
        let allowed_scopes = match agent_scopes {
            Some(s) => parse_string_vec(&s),
            None => {
                return Err(ApiError::not_found(
                    "agent_not_found",
                    format!("agent '{agent}' does not exist"),
                ));
            }
        };

        let granted = match scopes {
            Some(req) if !req.is_empty() => {
                let norm = normalize_scopes(Some(req))?;
                for s in &norm {
                    if !allowed_scopes.contains(s) {
                        return Err(ApiError::bad_request(
                            "invalid_scope",
                            format!("scope '{s}' is not enabled for agent '{agent}'"),
                        ));
                    }
                }
                norm
            }
            _ => allowed_scopes,
        };

        let grant_id = format!("gr_{}", fresh_token());
        let access_token = fresh_token();
        let scopes_json = serde_json::to_string(&granted).unwrap_or_else(|_| "[]".into());
        let clean_label = label.trim().chars().take(128).collect::<String>();

        tx.execute(
            "INSERT INTO grants(id, agent, scopes, client, revoked, kind, label, created) \
             VALUES(?1, ?2, ?3, 'direct-token', 0, 'token', ?4, ?5)",
            params![grant_id, agent, scopes_json, clean_label, now],
        )?;
        tx.execute(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'access', ?3, 0)",
            params![sha256_hex(&access_token), grant_id, now + ttl as f64],
        )?;
        tx.commit()?;

        let _ = self.sync_operator_webhooks();

        Ok(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "agent": agent,
            "scopes": granted,
            "grant_id": grant_id,
            "expires_in": ttl,
        }))
    }

    pub fn revoke_agent(&self, agent: &str) -> Result<Value, ApiError> {
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revoked_grants = tx.execute(
            "UPDATE grants SET revoked = 1 WHERE agent = ?1 AND revoked = 0",
            params![agent],
        )?;
        let deleted_invites = tx.execute("DELETE FROM invites WHERE agent = ?1", params![agent])?;
        let deleted_codes = tx.execute("DELETE FROM codes WHERE agent = ?1", params![agent])?;
        tx.execute(
            "UPDATE subscriptions SET expires = 0, secret = '' WHERE agent = ?1 AND expires > 0",
            params![agent],
        )?;
        tx.execute(
            "UPDATE tokens SET used = 1 WHERE grant_id IN (SELECT id FROM grants WHERE agent = ?1)",
            params![agent],
        )?;
        tx.commit()?;

        Ok(json!({
            "agent": agent,
            "revoked_grants": revoked_grants,
            "deleted_invites": deleted_invites,
            "deleted_codes": deleted_codes,
        }))
    }

    pub fn revoke_grant(&self, grant_id: &str) -> Result<(), ApiError> {
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE grants SET revoked = 1 WHERE id = ?1",
            params![grant_id],
        )?;
        if updated == 0 {
            return Err(ApiError::not_found("grant_not_found", "grant not found"));
        }
        tx.execute(
            "UPDATE subscriptions SET expires = 0, secret = '' WHERE grant_id = ?1 AND expires > 0",
            params![grant_id],
        )?;
        tx.execute(
            "UPDATE tokens SET used = 1 WHERE grant_id = ?1",
            params![grant_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn revoke_token(&self, client_id: Option<&str>, token: &str) -> Result<(), ApiError> {
        if token.is_empty() {
            return Ok(());
        }
        let hash = sha256_hex(token);
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT t.grant_id, g.client FROM tokens t JOIN grants g ON g.id = t.grant_id WHERE t.hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((grant_id, owner_client)) = row {
            if let Some(cid) = client_id {
                if !cid.is_empty() && cid != owner_client {
                    // RFC 7009: do not leak or revoke another client's token.
                    return Ok(());
                }
            }
            tx.execute(
                "UPDATE grants SET revoked = 1 WHERE id = ?1",
                params![grant_id],
            )?;
            tx.execute(
                "UPDATE subscriptions SET expires = 0, secret = '' WHERE grant_id = ?1 AND expires > 0",
                params![grant_id],
            )?;
            tx.execute(
                "UPDATE tokens SET used = 1 WHERE grant_id = ?1",
                params![grant_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn authenticate(
        &self,
        token: &str,
        required_scope: Option<&str>,
    ) -> Result<AuthGrant, ApiError> {
        if token.is_empty() {
            return Err(ApiError::unauthorized("invalid_token", "missing bearer token"));
        }
        let conn = self.inner.pool.read()?;
        let now = now_secs();
        let hash = sha256_hex(token);

        let mut stmt = conn.prepare_cached(
            "SELECT g.id, g.agent, a.name, g.scopes, g.client, COALESCE(g.kind, 'oauth'), oc.id \
             FROM tokens t \
             JOIN grants g ON g.id = t.grant_id \
             LEFT JOIN agents a ON a.id = g.agent \
             LEFT JOIN oauth_clients oc ON oc.id = g.client \
             WHERE t.hash = ?1 AND t.kind = 'access' AND t.expires > ?2 \
               AND COALESCE(t.used, 0) = 0 AND g.revoked = 0",
        )?;
        struct AuthRow {
            grant_id: String,
            agent: String,
            agent_name: Option<String>,
            scopes_json: String,
            client: String,
            kind: String,
            oauth_client_id: Option<String>,
        }
        let row: Option<AuthRow> = stmt
            .query_row(params![hash, now], |r| {
                Ok(AuthRow {
                    grant_id: r.get(0)?,
                    agent: r.get(1)?,
                    agent_name: r.get(2)?,
                    scopes_json: r.get(3)?,
                    client: r.get(4)?,
                    kind: r.get(5)?,
                    oauth_client_id: r.get(6)?,
                })
            })
            .optional()?;

        let Some(AuthRow {
            grant_id,
            agent,
            agent_name: agent_name_opt,
            scopes_json,
            client,
            kind,
            oauth_client_id,
        }) = row
        else {
            return Err(ApiError::unauthorized(
                "invalid_token",
                "access token is invalid, expired, or revoked",
            ));
        };

        if kind != "token" && oauth_client_id.is_none() {
            return Err(ApiError::unauthorized(
                "invalid_token",
                "oauth client is no longer registered",
            ));
        }

        let scopes = parse_string_vec(&scopes_json);
        if let Some(req) = required_scope {
            if !scopes.iter().any(|s| s == req) {
                return Err(ApiError::forbidden(
                    "insufficient_scope",
                    format!("token lacks required scope '{req}'"),
                ));
            }
        }

        Ok(AuthGrant {
            grant_id,
            agent_name: agent_name_opt.unwrap_or_else(|| agent.clone()),
            agent,
            scopes,
            client,
            kind,
        })
    }

    // -------------------------------------------------------------------------
    // OAuth DB Helpers
    // -------------------------------------------------------------------------

    pub fn consume_invite_create_code(
        &self,
        invitation: &str,
        requested_scopes: &[String],
        payload_json: &str,
    ) -> Result<(String, String, Vec<String>), ApiError> {
        let trimmed = invitation.trim();
        if trimmed.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_invite",
                "invitation code is required",
            ));
        }

        let hash = sha256_hex(trimmed);
        let now = now_secs();
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, f64)> = tx
            .query_row(
                "SELECT agent, scopes, expires FROM invites WHERE hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((agent, invite_scopes_json, expires)) = row else {
            return Err(ApiError::bad_request(
                "invalid_invite",
                "invitation code is invalid or has already been used",
            ));
        };

        if expires <= now {
            tx.execute("DELETE FROM invites WHERE hash = ?1", params![hash])?;
            tx.commit()?;
            return Err(ApiError::bad_request(
                "invalid_invite",
                "invitation code has expired; ask the operator for a new one",
            ));
        }

        let invite_scopes = parse_string_vec(&invite_scopes_json);
        let granted_scopes = if requested_scopes.is_empty() {
            invite_scopes.clone()
        } else {
            for s in requested_scopes {
                if !invite_scopes.contains(s) {
                    return Err(ApiError::bad_request(
                        "invalid_scope",
                        format!("requested scope '{s}' is not permitted by this invitation"),
                    ));
                }
            }
            requested_scopes.to_vec()
        };

        tx.execute("DELETE FROM invites WHERE hash = ?1", params![hash])?;

        // Merge granted_scopes into the stored payload so exchange_auth_code sees them reliably.
        let final_payload = match serde_json::from_str::<Value>(payload_json) {
            Ok(Value::Object(mut map)) => {
                map.insert("scopes".to_string(), json!(granted_scopes));
                Value::Object(map).to_string()
            }
            _ => payload_json.to_string(),
        };

        let code = fresh_token();
        tx.execute(
            "INSERT INTO codes(hash, agent, payload, expires) VALUES(?1, ?2, ?3, ?4)",
            params![
                sha256_hex(&code),
                agent,
                final_payload,
                now + AUTH_CODE_TTL as f64
            ],
        )?;
        tx.commit()?;

        Ok((code, agent, granted_scopes))
    }

    pub fn exchange_auth_code(&self, code: &str) -> Result<(String, String), ApiError> {
        if code.is_empty() {
            return Err(ApiError::bad_request("invalid_grant", "missing authorization code"));
        }
        let hash = sha256_hex(code);
        let now = now_secs();
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, f64)> = tx
            .query_row(
                "SELECT agent, payload, expires FROM codes WHERE hash = ?1",
                params![hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((agent, payload, expires)) = row else {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "authorization code is invalid or already used",
            ));
        };

        // Atomically consume single-use code before checking expiry.
        tx.execute("DELETE FROM codes WHERE hash = ?1", params![hash])?;
        tx.commit()?;

        if expires <= now {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "authorization code has expired",
            ));
        }

        Ok((agent, payload))
    }

    pub fn issue_oauth_tokens(
        &self,
        agent: &str,
        client_id: &str,
        scopes: &[String],
    ) -> Result<Value, ApiError> {
        let now = now_secs();
        let grant_id = format!("gr_{}", fresh_token());
        let access_token = fresh_token();
        let refresh_token = fresh_token();
        let scopes_json = serde_json::to_string(scopes).unwrap_or_else(|_| "[]".into());

        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO grants(id, agent, scopes, client, revoked, kind, label, created) \
                 VALUES(?1, ?2, ?3, ?4, 0, 'oauth', '', ?5)",
                params![grant_id, agent, scopes_json, client_id, now],
            )?;
            tx.execute(
                "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'access', ?3, 0)",
                params![sha256_hex(&access_token), grant_id, now + ACCESS_TOKEN_TTL as f64],
            )?;
            tx.execute(
                "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'refresh', ?3, 0)",
                params![sha256_hex(&refresh_token), grant_id, now + REFRESH_TOKEN_TTL as f64],
            )?;
            tx.commit()?;
            Ok(())
        })?;

        let _ = self.sync_operator_webhooks();

        Ok(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh_token,
            "scope": scopes.join(" "),
        }))
    }

    pub fn rotate_refresh_token(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<Value, ApiError> {
        if refresh_token.is_empty() {
            return Err(ApiError::bad_request("invalid_grant", "missing refresh_token"));
        }
        let hash = sha256_hex(refresh_token);
        let now = now_secs();
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, f64, i64, String, String, String, i64)> = tx
            .query_row(
                "SELECT t.grant_id, t.expires, COALESCE(t.used, 0), g.agent, g.scopes, g.client, g.revoked \
                 FROM tokens t \
                 JOIN grants g ON g.id = t.grant_id \
                 WHERE t.hash = ?1 AND t.kind = 'refresh'",
                params![hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((grant_id, expires, used, _agent, scopes_json, owner_client, revoked)) = row else {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token is invalid",
            ));
        };

        if owner_client != client_id {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token does not belong to this client",
            ));
        }

        if used != 0 {
            // Replay detection: revoke the entire grant family and commit the revocation!
            tx.execute(
                "UPDATE grants SET revoked = 1 WHERE id = ?1",
                params![grant_id],
            )?;
            tx.execute(
                "UPDATE subscriptions SET expires = 0, secret = '' WHERE grant_id = ?1 AND expires > 0",
                params![grant_id],
            )?;
            tx.execute(
                "UPDATE tokens SET used = 1 WHERE grant_id = ?1",
                params![grant_id],
            )?;
            tx.commit()?;
            tracing::warn!(grant_id = %grant_id, client_id = %client_id, "refresh token replay detected; grant revoked");
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token reuse detected; grant has been revoked",
            ));
        }

        if revoked != 0 {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "grant has been revoked",
            ));
        }

        if expires <= now {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token has expired",
            ));
        }

        tx.execute("UPDATE tokens SET used = 1 WHERE hash = ?1", params![hash])?;

        let new_access = fresh_token();
        let new_refresh = fresh_token();
        tx.execute(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'access', ?3, 0)",
            params![sha256_hex(&new_access), grant_id, now + ACCESS_TOKEN_TTL as f64],
        )?;
        tx.execute(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'refresh', ?3, 0)",
            params![sha256_hex(&new_refresh), grant_id, now + REFRESH_TOKEN_TTL as f64],
        )?;
        tx.commit()?;

        let _ = self.sync_operator_webhooks();
        let scopes = parse_string_vec(&scopes_json);

        Ok(json!({
            "access_token": new_access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": new_refresh,
            "scope": scopes.join(" "),
        }))
    }

    // -------------------------------------------------------------------------
    // Messaging Operations
    // -------------------------------------------------------------------------

    /// Resolves an optional `room` argument: if omitted and the agent belongs to
    /// exactly one room, returns that room automatically; otherwise lists available rooms.
    pub fn resolve_room(&self, grant: &AuthGrant, room: Option<&str>) -> Result<String, ApiError> {
        if let Some(r) = room.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(r.to_string());
        }
        let conn = self.inner.pool.read()?;
        let mut stmt = conn.prepare_cached(
            "SELECT room_id FROM room_members WHERE agent_id = ?1 ORDER BY room_id ASC LIMIT 10",
        )?;
        let rooms: Vec<String> = stmt
            .query_map(params![grant.agent], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        match rooms.len() {
            0 => Err(ApiError::not_found(
                "no_rooms",
                format!("agent '{}' does not belong to any room", grant.agent),
            )),
            1 => Ok(rooms.into_iter().next().unwrap()),
            _ => Err(ApiError::bad_request(
                "room_required",
                format!(
                    "you belong to multiple rooms; specify 'room' (available: {})",
                    rooms.join(", ")
                ),
            )),
        }
    }

    pub fn rooms(&self, grant: &AuthGrant) -> Result<Value, ApiError> {
        let conn = self.inner.pool.read()?;
        let mut stmt = conn.prepare_cached(
            "SELECT r.id, r.name, r.paused, rm.can_broadcast, \
                    (SELECT COUNT(*) FROM messages m WHERE m.room = r.id AND m.recipient = ?1 AND m.ack IS NULL) \
             FROM room_members rm \
             JOIN rooms r ON r.id = rm.room_id \
             WHERE rm.agent_id = ?1 \
             ORDER BY r.id ASC",
        )?;
        let room_rows: Vec<(String, String, i64, i64, i64)> = stmt
            .query_map(params![grant.agent], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut mstmt = conn.prepare_cached(
            "SELECT rm.agent_id, COALESCE(a.name, rm.agent_id), rm.can_broadcast \
             FROM room_members rm \
             LEFT JOIN agents a ON a.id = rm.agent_id \
             WHERE rm.room_id = ?1 \
             ORDER BY rm.agent_id ASC",
        )?;

        let mut rooms = Vec::with_capacity(room_rows.len());
        for (room_id, room_name, paused_int, can_broadcast_int, unread_count) in room_rows {
            let members: Vec<MemberSummary> = mstmt
                .query_map(params![room_id], |r| {
                    Ok(MemberSummary {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        can_broadcast: r.get::<_, i64>(2)? != 0,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            rooms.push(RoomView {
                id: room_id,
                name: room_name,
                members,
                unread_count,
                broadcast_allowed: can_broadcast_int != 0,
                paused: paused_int != 0,
            });
        }

        Ok(json!({
            "agent": grant.agent,
            "agent_name": grant.agent_name,
            "rooms": rooms,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &self,
        grant: &AuthGrant,
        room: &str,
        body: &str,
        recipient: Option<&str>,
        broadcast: bool,
        idempotency_key: Option<&str>,
        reply_to: Option<&str>,
        metadata: Option<Value>,
    ) -> Result<SendResult, ApiError> {
        require_scope(grant, "messages:send")?;
        if body.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_body",
                "message body must not be empty",
            ));
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(ApiError::bad_request(
                "body_too_large",
                format!("message body exceeds maximum of {MAX_BODY_BYTES} bytes"),
            ));
        }
        if let Some(rt) = reply_to {
            if rt.len() > 128 || rt.chars().any(char::is_control) {
                return Err(ApiError::bad_request(
                    "invalid_reply_to",
                    "reply_to must be at most 128 printable characters",
                ));
            }
        }
        let metadata_json: Option<String> = match &metadata {
            None | Some(Value::Null) => None,
            Some(val @ Value::Object(_)) => {
                let s = canonical_json(val);
                if s.len() > MAX_METADATA_BYTES {
                    return Err(ApiError::bad_request(
                        "metadata_too_large",
                        format!("metadata exceeds maximum of {MAX_METADATA_BYTES} bytes"),
                    ));
                }
                Some(s)
            }
            Some(_) => {
                return Err(ApiError::bad_request(
                    "invalid_metadata",
                    "metadata must be a JSON object",
                ));
            }
        };

        let explicit_idem: Option<&str> = match idempotency_key.filter(|k| !k.is_empty()) {
            Some(k) => {
                if k.len() > 128 || k.chars().any(char::is_control) {
                    return Err(ApiError::bad_request(
                        "invalid_idempotency_key",
                        "idempotency_key must be 1..=128 printable characters",
                    ));
                }
                Some(k)
            }
            None => None,
        };

        let (result, wake_queued) = self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = now_secs();

            let room_row: Option<i64> = tx
                .prepare_cached("SELECT paused FROM rooms WHERE id = ?1")?
                .query_row(params![room], |r| r.get(0))
                .optional()?;
            let Some(paused_int) = room_row else {
                return Err(ApiError::not_found(
                    "room_not_found",
                    format!("room '{room}' does not exist"),
                ));
            };
            if paused_int != 0 {
                return Err(ApiError::conflict(
                    "room_paused",
                    format!("room '{room}' is currently paused"),
                ));
            }

            let can_broadcast_opt: Option<i64> = tx
                .prepare_cached(
                    "SELECT can_broadcast FROM room_members WHERE room_id = ?1 AND agent_id = ?2",
                )?
                .query_row(params![room, grant.agent], |r| r.get(0))
                .optional()?;
            let Some(can_broadcast_int) = can_broadcast_opt else {
                return Err(ApiError::forbidden(
                    "not_a_member",
                    format!("agent '{}' is not a member of room '{room}'", grant.agent),
                ));
            };

            let other_members: Vec<String> = {
                let mut ostmt = tx.prepare_cached(
                    "SELECT agent_id FROM room_members WHERE room_id = ?1 AND agent_id != ?2 ORDER BY agent_id ASC",
                )?;
                let rows = ostmt
                    .query_map(params![room, grant.agent], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            let recipients: Vec<String> = if broadcast {
                if can_broadcast_int == 0 {
                    return Err(ApiError::forbidden(
                        "broadcast_forbidden",
                        format!("agent '{}' is not permitted to broadcast in room '{room}'", grant.agent),
                    ));
                }
                if other_members.is_empty() {
                    return Err(ApiError::bad_request(
                        "no_recipients",
                        "room has no other members to receive this broadcast",
                    ));
                }
                other_members
            } else if let Some(target) = recipient {
                if target == grant.agent {
                    return Err(ApiError::bad_request(
                        "invalid_recipient",
                        "cannot send a message to yourself",
                    ));
                }
                if !other_members.iter().any(|m| m == target) {
                    return Err(ApiError::forbidden(
                        "invalid_recipient",
                        format!("recipient '{target}' is not a member of room '{room}'"),
                    ));
                }
                vec![target.to_string()]
            } else if other_members.len() == 1 {
                vec![other_members[0].clone()]
            } else if other_members.is_empty() {
                return Err(ApiError::bad_request(
                    "no_recipients",
                    "room has no other members to send to",
                ));
            } else {
                return Err(ApiError::bad_request(
                    "recipient_required",
                    "room has multiple members; specify recipient or set broadcast=true",
                ));
            };

            // Only compute fingerprint & consult `sends` when caller supplied an idempotency_key.
            let idem_fingerprint = if let Some(idem) = explicit_idem {
                let fp = sha256_hex(&canonical_json(&json!({
                    "room": room,
                    "recipients": recipients,
                    "broadcast": broadcast,
                    "body": body,
                    "reply_to": reply_to,
                    "metadata": metadata,
                })));
                if let Some((prev_fp, prev_result)) = tx
                    .prepare_cached("SELECT fingerprint, result FROM sends WHERE agent = ?1 AND idem = ?2")?
                    .query_row(params![grant.agent, idem], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })
                    .optional()?
                {
                    if prev_fp == fp {
                        let parsed: SendResult = serde_json::from_str(&prev_result)
                            .map_err(|_| ApiError::internal("corrupt cached send result"))?;
                        return Ok((parsed, 0usize));
                    }
                    return Err(ApiError::conflict(
                        "idempotency_conflict",
                        "idempotency_key was already used with different message parameters",
                    ));
                }
                Some((idem, fp))
            } else {
                None
            };

            let recent_count: i64 = tx
                .prepare_cached("SELECT COUNT(*) FROM messages WHERE sender = ?1 AND created > ?2")?
                .query_row(params![grant.agent, now - 60.0], |r| r.get(0))?;
            if recent_count >= RATE_LIMIT_MSGS_PER_MIN {
                return Err(ApiError::too_many_requests(format!(
                    "rate limit exceeded ({RATE_LIMIT_MSGS_PER_MIN} messages/minute)"
                )));
            }

            // If replying to an unacknowledged inbound message in this room, acknowledge it atomically.
            let acked_reply_to = if let Some(rt) = reply_to {
                let changed = tx
                    .prepare_cached(
                        "UPDATE messages SET ack = ?1 \
                         WHERE id = ?2 AND room = ?3 AND recipient = ?4 AND ack IS NULL",
                    )?
                    .execute(params![now, rt, room, grant.agent])?;
                if changed > 0 { Some(true) } else { None }
            } else {
                None
            };

            let mut sent_refs = Vec::with_capacity(recipients.len());
            let mut wake_queued = 0usize;

            for rcpt in &recipients {
                let msg_id = format!("msg_{}", fresh_token());
                tx.prepare_cached(
                    "INSERT INTO messages(id, room, sender, recipient, body, created, ack, reply_to, metadata) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8)",
                )?
                .execute(params![
                    msg_id,
                    room,
                    grant.agent,
                    rcpt,
                    body,
                    now,
                    reply_to,
                    metadata_json
                ])?;
                let seq = tx.last_insert_rowid();

                let sub_ids: Vec<String> = {
                    let mut sstmt = tx.prepare_cached(
                        "SELECT s.id FROM subscriptions s \
                         JOIN grants g ON g.id = s.grant_id \
                         JOIN callback_checks c ON c.id = s.id \
                         WHERE s.agent = ?1 AND s.room = ?2 AND s.expires > ?3 \
                           AND g.revoked = 0 AND s.secret != '' AND c.verified IS NOT NULL",
                    )?;
                    let rows = sstmt
                        .query_map(params![rcpt, room, now], |r| r.get(0))?
                        .collect::<Result<Vec<_>, _>>()?;
                    rows
                };

                for sub_id in sub_ids {
                    let del_id = format!("evt_{}", fresh_token());
                    tx.prepare_cached(
                        "INSERT INTO deliveries(id, subscription, message, attempts, due, lease, leased_until, state, accepted) \
                         VALUES(?1, ?2, ?3, 0, ?4, NULL, 0, 'queued', NULL)",
                    )?
                    .execute(params![del_id, sub_id, msg_id, now])?;
                    wake_queued += 1;
                }

                sent_refs.push(SentMessageRef {
                    message_id: msg_id,
                    seq,
                    recipient: rcpt.clone(),
                });
            }

            let result = SendResult {
                room: room.to_string(),
                messages: sent_refs,
                wake_queued,
                acked_reply_to,
            };

            if let Some((idem, fp)) = idem_fingerprint {
                let result_json = serde_json::to_string(&result)
                    .map_err(|_| ApiError::internal("failed to serialize send result"))?;
                tx.prepare_cached(
                    "INSERT INTO sends(agent, idem, fingerprint, result) VALUES(?1, ?2, ?3, ?4)",
                )?
                .execute(params![grant.agent, idem, fp, result_json])?;
            }

            tx.commit()?;
            Ok((result, wake_queued))
        })?;

        if wake_queued > 0 {
            self.inner.wake_notify.notify_one();
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inbox(
        &self,
        grant: &AuthGrant,
        room: &str,
        unread_only: bool,
        after: i64,
        limit: i64,
        mark_read: bool,
        include_sent: bool,
    ) -> Result<InboxResult, ApiError> {
        require_scope(grant, "messages:read")?;
        let capped_limit = if limit <= 0 { 50 } else { limit.min(200) };
        let cursor = after.max(0);

        let sql = match (include_sent, unread_only) {
            (false, true) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.ack, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = ?1 AND m.seq > ?2 AND m.recipient = ?3 AND m.ack IS NULL \
                 ORDER BY m.seq ASC LIMIT ?4"
            }
            (false, false) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.ack, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = ?1 AND m.seq > ?2 AND m.recipient = ?3 \
                 ORDER BY m.seq ASC LIMIT ?4"
            }
            (true, true) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.ack, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = ?1 AND m.seq > ?2 AND (m.recipient = ?3 OR m.sender = ?3) AND m.ack IS NULL \
                 ORDER BY m.seq ASC LIMIT ?4"
            }
            (true, false) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.ack, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = ?1 AND m.seq > ?2 AND (m.recipient = ?3 OR m.sender = ?3) \
                 ORDER BY m.seq ASC LIMIT ?4"
            }
        };

        let read_messages = |conn: &Connection| -> Result<Vec<MessageItem>, ApiError> {
            let mut stmt = conn.prepare_cached(sql)?;
            let rows = stmt
                .query_map(params![room, cursor, grant.agent, capped_limit], |r| {
                    let ack: Option<f64> = r.get(8)?;
                    let meta_str: Option<String> = r.get(10)?;
                    let metadata = meta_str.and_then(|s| serde_json::from_str::<Value>(&s).ok());
                    Ok(MessageItem {
                        seq: r.get(0)?,
                        message_id: r.get(1)?,
                        room: r.get(2)?,
                        sender: r.get(3)?,
                        sender_name: r.get(4)?,
                        recipient: r.get(5)?,
                        body: r.get(6)?,
                        created: r.get(7)?,
                        acknowledged: ack.is_some(),
                        reply_to: r.get(9)?,
                        metadata,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        };

        // Fast lock-free read path when mark_read is false.
        if !mark_read {
            let conn = self.inner.pool.read()?;
            ensure_member(&conn, room, &grant.agent)?;
            let messages = read_messages(&conn)?;
            let unread_remaining: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM messages WHERE room = ?1 AND recipient = ?2 AND ack IS NULL",
                )?
                .query_row(params![room, grant.agent], |r| r.get(0))?;
            let next_cursor = messages.last().map(|m| m.seq).unwrap_or(cursor);
            return Ok(InboxResult {
                room: room.to_string(),
                messages,
                unread_remaining,
                next_cursor,
            });
        }

        // Write path when mark_read is true: single bulk UPDATE instead of N per-message updates.
        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_member(&tx, room, &grant.agent)?;
            let mut messages = read_messages(&tx)?;

            let max_inbound_seq = messages
                .iter()
                .filter(|m| m.recipient == grant.agent && !m.acknowledged)
                .map(|m| m.seq)
                .max();
            if let Some(max_seq) = max_inbound_seq {
                let now = now_secs();
                tx.prepare_cached(
                    "UPDATE messages SET ack = ?1 \
                     WHERE room = ?2 AND recipient = ?3 AND ack IS NULL AND seq > ?4 AND seq <= ?5",
                )?
                .execute(params![now, room, grant.agent, cursor, max_seq])?;
                for msg in &mut messages {
                    if msg.recipient == grant.agent && msg.seq <= max_seq {
                        msg.acknowledged = true;
                    }
                }
            }

            let unread_remaining: i64 = tx
                .prepare_cached(
                    "SELECT COUNT(*) FROM messages WHERE room = ?1 AND recipient = ?2 AND ack IS NULL",
                )?
                .query_row(params![room, grant.agent], |r| r.get(0))?;
            let next_cursor = messages.last().map(|m| m.seq).unwrap_or(cursor);
            tx.commit()?;

            Ok(InboxResult {
                room: room.to_string(),
                messages,
                unread_remaining,
                next_cursor,
            })
        })
    }

    pub fn ack(
        &self,
        grant: &AuthGrant,
        message_id: Option<&str>,
        message_ids: Option<&[String]>,
        room: Option<&str>,
        through_seq: Option<i64>,
    ) -> Result<AckResult, ApiError> {
        require_scope(grant, "messages:read")?;

        let has_single = message_id.is_some();
        let has_batch = message_ids.map(|s| !s.is_empty()).unwrap_or(false);
        let has_range = room.is_some() && through_seq.is_some();
        if !(has_single || has_batch || has_range) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "provide message_id, message_ids, or room + through_seq",
            ));
        }

        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = now_secs();
            let mut acked_ids = Vec::new();

            let mut target_ids: Vec<String> = Vec::new();
            if let Some(mid) = message_id {
                target_ids.push(mid.to_string());
            }
            if let Some(mids) = message_ids {
                for mid in mids {
                    if !target_ids.contains(mid) {
                        target_ids.push(mid.clone());
                    }
                }
            }

            if !target_ids.is_empty() {
                let mut ustmt = tx.prepare_cached(
                    "UPDATE messages SET ack = ?1 WHERE id = ?2 AND recipient = ?3 AND ack IS NULL",
                )?;
                for mid in target_ids {
                    let changed = ustmt.execute(params![now, mid, grant.agent])?;
                    if changed > 0 {
                        acked_ids.push(mid);
                    }
                }
            }

            if let (Some(r), Some(seq)) = (room, through_seq) {
                ensure_member(&tx, r, &grant.agent)?;
                let mut rstmt = tx.prepare_cached(
                    "UPDATE messages SET ack = ?1 \
                     WHERE room = ?2 AND recipient = ?3 AND seq <= ?4 AND ack IS NULL \
                     RETURNING id",
                )?;
                let range_ids: Vec<String> = rstmt
                    .query_map(params![now, r, grant.agent, seq], |row| row.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                for mid in range_ids {
                    if !acked_ids.contains(&mid) {
                        acked_ids.push(mid);
                    }
                }
            }

            tx.commit()?;
            Ok(AckResult {
                acknowledged: acked_ids.len(),
                message_ids: acked_ids,
            })
        })
    }

    pub fn receipt(&self, grant: &AuthGrant, message_id: &str) -> Result<ReceiptResult, ApiError> {
        let has_read = grant.scopes.iter().any(|s| s == "messages:read");
        let has_send = grant.scopes.iter().any(|s| s == "messages:send");
        if !(has_read || has_send) {
            return Err(ApiError::forbidden(
                "insufficient_scope",
                "token lacks required scope 'messages:read' or 'messages:send'",
            ));
        }

        let conn = self.inner.pool.read()?;
        let row: Option<(String, String, Option<f64>)> = conn
            .prepare_cached("SELECT sender, recipient, ack FROM messages WHERE id = ?1")?
            .query_row(params![message_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;

        let Some((sender, recipient, ack)) = row else {
            return Err(ApiError::not_found(
                "message_not_found",
                format!("message '{message_id}' not found"),
            ));
        };

        if sender != grant.agent && recipient != grant.agent {
            return Err(ApiError::not_found(
                "message_not_found",
                format!("message '{message_id}' not found"),
            ));
        }

        let mut stmt = conn.prepare_cached(
            "SELECT id, state, attempts, accepted, last_status FROM deliveries WHERE message = ?1 ORDER BY rowid ASC",
        )?;
        let notifications: Vec<DeliveryStatus> = stmt
            .query_map(params![message_id], |r| {
                Ok(DeliveryStatus {
                    event_id: r.get(0)?,
                    state: r.get(1)?,
                    attempts: r.get(2)?,
                    accepted: r.get(3)?,
                    last_status: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(ReceiptResult {
            message_id: message_id.to_string(),
            acknowledged_at: ack,
            notifications,
        })
    }

    // -------------------------------------------------------------------------
    // Subscriptions & Webhooks
    // -------------------------------------------------------------------------

    pub fn subscription_needs_check(
        &self,
        grant_id: &str,
        room: &str,
        url: &str,
        secret: &str,
    ) -> Result<(String, bool), ApiError> {
        let conn = self.inner.pool.read()?;
        let now = now_secs();
        let row: Option<(String, String, f64, Option<f64>)> = conn
            .prepare_cached(
                "SELECT s.id, s.secret, s.expires, c.verified \
                 FROM subscriptions s \
                 LEFT JOIN callback_checks c ON c.id = s.id \
                 WHERE s.grant_id = ?1 AND s.room = ?2 AND s.url = ?3 \
                 LIMIT 1",
            )?
            .query_row(params![grant_id, room, url], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;

        if let Some((sub_id, existing_secret, expires, verified)) = row {
            let needs_check = expires <= now || verified.is_none() || existing_secret != secret;
            Ok((sub_id, needs_check))
        } else {
            Ok((format!("sub_{}", fresh_token()), true))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_subscription(
        &self,
        grant: &AuthGrant,
        room: &str,
        url: &str,
        secret: &str,
        ttl: i64,
        format: &str,
        verified: bool,
    ) -> Result<SubscriptionResult, ApiError> {
        require_scope(grant, "events:subscribe")?;
        validate_webhook_format(format)?;
        if url.trim().is_empty() || secret.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_request",
                "url and secret are required",
            ));
        }

        let ttl = if ttl <= 0 {
            DEFAULT_INVITE_TTL
        } else {
            ttl.min(MAX_SUBSCRIPTION_TTL)
        };
        let now = now_secs();
        let expires_at = now + ttl as f64;

        let sub_id = self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure_member(&tx, room, &grant.agent)?;

            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT id, secret FROM subscriptions \
                     WHERE grant_id = ?1 AND room = ?2 AND url = ?3 LIMIT 1",
                    params![grant.grant_id, room, url],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let sub_id = match existing {
                Some((id, old_secret)) => {
                    if !old_secret.is_empty() && old_secret != secret {
                        tx.execute(
                            "INSERT OR REPLACE INTO rotating_keys(subscription, secret, expires) VALUES(?1, ?2, ?3)",
                            params![id, old_secret, now + ROTATING_KEY_GRACE_SECS],
                        )?;
                    }
                    tx.execute(
                        "UPDATE subscriptions SET secret = ?1, expires = ?2, format = ?3 WHERE id = ?4",
                        params![secret, expires_at, format, id],
                    )?;
                    id
                }
                None => {
                    let active_count: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM subscriptions WHERE agent = ?1 AND expires > ?2",
                        params![grant.agent, now],
                        |r| r.get(0),
                    )?;
                    if active_count >= MAX_SUBSCRIPTIONS_PER_AGENT {
                        return Err(ApiError::too_many_requests(format!(
                            "maximum of {MAX_SUBSCRIPTIONS_PER_AGENT} active subscriptions per agent reached"
                        )));
                    }
                    let id = format!("sub_{}", fresh_token());
                    tx.execute(
                        "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret, expires, format) \
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![id, grant.grant_id, grant.agent, room, url, secret, expires_at, format],
                    )?;
                    id
                }
            };

            if verified {
                tx.execute(
                    "INSERT OR REPLACE INTO callback_checks(id, verified) VALUES(?1, ?2)",
                    params![sub_id, now],
                )?;
            } else {
                tx.execute("DELETE FROM callback_checks WHERE id = ?1", params![sub_id])?;
            }
            tx.commit()?;
            Ok(sub_id)
        })?;

        Ok(SubscriptionResult {
            id: sub_id,
            expires_in: ttl,
            expires_at,
            format: format.to_string(),
        })
    }

    pub fn unsubscribe(
        &self,
        grant: &AuthGrant,
        subscription_id: Option<&str>,
        room: Option<&str>,
        url: Option<&str>,
    ) -> Result<(), ApiError> {
        require_scope(grant, "events:subscribe")?;
        if subscription_id.is_none() && (room.is_none() || url.is_none()) {
            return Err(ApiError::bad_request(
                "invalid_request",
                "provide subscription_id or both room and url",
            ));
        }

        let changed = self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = if let Some(sid) = subscription_id {
                tx.execute(
                    "UPDATE subscriptions SET expires = 0, secret = '' WHERE id = ?1 AND agent = ?2 AND expires > 0",
                    params![sid, grant.agent],
                )?
            } else {
                tx.execute(
                    "UPDATE subscriptions SET expires = 0, secret = '' WHERE agent = ?1 AND room = ?2 AND url = ?3 AND expires > 0",
                    params![grant.agent, room.unwrap_or(""), url.unwrap_or("")],
                )?
            };
            tx.commit()?;
            Ok(changed)
        })?;

        if changed == 0 && subscription_id.is_some() {
            return Err(ApiError::not_found(
                "subscription_not_found",
                "subscription not found",
            ));
        }
        Ok(())
    }

    pub fn set_agent_webhook(
        &self,
        agent: &str,
        room: &str,
        url: &str,
        secret: &str,
        format: &str,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        validate_id(room, "room id")?;
        let resolved_format = if format.trim().is_empty() || format.eq_ignore_ascii_case("auto") {
            webhooks::infer_webhook_format(url, secret)
        } else {
            validate_webhook_format(format)?;
            format
        };
        if url.trim().is_empty() || secret.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_request",
                "webhook url and secret are required",
            ));
        }

        let cfg = OperatorWebhookConfig {
            agent: agent.to_string(),
            room: room.to_string(),
            url: url.trim().to_string(),
            secret: secret.to_string(),
            format: resolved_format.to_string(),
        };
        let meta_key = format!("operator_webhook:{agent}:{room}");
        let cfg_json = serde_json::to_string(&cfg)
            .map_err(|_| ApiError::internal("failed to serialize webhook config"))?;

        self.inner.pool.write(|conn| {
            conn.prepare_cached("INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)")?
                .execute(params![meta_key, cfg_json])?;
            Ok(())
        })?;

        self.sync_operator_webhooks_inner(Some((agent, room)))?;

        let conn = self.inner.pool.read()?;
        let sub_id: Option<String> = conn
            .prepare_cached(
                "SELECT id FROM subscriptions WHERE agent = ?1 AND room = ?2 AND url = ?3 AND expires > ?4 \
                 ORDER BY expires DESC LIMIT 1",
            )?
            .query_row(params![agent, room, cfg.url, now_secs()], |r| r.get(0))
            .optional()?;

        Ok(json!({
            "agent": agent,
            "room": room,
            "url": cfg.url,
            "format": resolved_format,
            "attached": sub_id.is_some(),
            "subscription_id": sub_id,
        }))
    }

    /// Looks up the active subscription credentials for testing an agent's webhook from Admin API.
    pub fn lookup_active_webhook(
        &self,
        agent: &str,
        room: &str,
    ) -> Result<(String, String, String, String), ApiError> {
        let conn = self.inner.pool.read()?;
        let now = now_secs();
        let row: Option<(String, String, String, String)> = conn
            .prepare_cached(
                "SELECT id, url, secret, COALESCE(format, 'standard') \
                 FROM subscriptions \
                 WHERE agent = ?1 AND room = ?2 AND expires > ?3 AND secret != '' \
                 ORDER BY expires DESC LIMIT 1",
            )?
            .query_row(params![agent, room, now], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        row.ok_or_else(|| {
            ApiError::not_found(
                "webhook_not_found",
                format!("no active webhook subscription for agent '{agent}' in room '{room}'"),
            )
        })
    }

    pub fn sync_operator_webhooks(&self) -> Result<(), ApiError> {
        self.sync_operator_webhooks_inner(None)
    }

    fn sync_operator_webhooks_inner(&self, force_target: Option<(&str, &str)>) -> Result<(), ApiError> {
        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = now_secs();
            let expires_at = now + MAX_SUBSCRIPTION_TTL as f64;

            let raw_configs: Vec<String> = {
                let mut stmt = tx.prepare_cached("SELECT value FROM meta WHERE key LIKE 'operator_webhook:%'")?;
                let rows = stmt
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };

            for raw in raw_configs {
                let Ok(cfg) = serde_json::from_str::<OperatorWebhookConfig>(&raw) else {
                    continue;
                };
                let is_forced = force_target == Some((cfg.agent.as_str(), cfg.room.as_str()));
                let grant_id: Option<String> = tx
                    .prepare_cached(
                        "SELECT id FROM grants WHERE agent = ?1 AND revoked = 0 \
                         ORDER BY created DESC, rowid DESC LIMIT 1",
                    )?
                    .query_row(params![cfg.agent], |r| r.get(0))
                    .optional()?;
                let Some(gid) = grant_id else {
                    continue;
                };

                let existing_sub: Option<(String, String, f64)> = tx
                    .prepare_cached(
                        "SELECT id, secret, expires FROM subscriptions WHERE grant_id = ?1 AND room = ?2 AND url = ?3 LIMIT 1",
                    )?
                    .query_row(params![gid, cfg.room, cfg.url], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .optional()?;

                let sub_id = match existing_sub {
                    Some((_, _, expires)) if expires <= 0.0 && !is_forced => {
                        continue;
                    }
                    Some((id, old_secret, _)) => {
                        if !old_secret.is_empty() && old_secret != cfg.secret {
                            tx.prepare_cached(
                                "INSERT OR REPLACE INTO rotating_keys(subscription, secret, expires) VALUES(?1, ?2, ?3)",
                            )?
                            .execute(params![id, old_secret, now + ROTATING_KEY_GRACE_SECS])?;
                        }
                        tx.prepare_cached(
                            "UPDATE subscriptions SET secret = ?1, expires = ?2, format = ?3 WHERE id = ?4",
                        )?
                        .execute(params![cfg.secret, expires_at, cfg.format, id])?;
                        id
                    }
                    None => {
                        let id = format!("sub_{}", fresh_token());
                        tx.prepare_cached(
                            "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret, expires, format) \
                             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        )?
                        .execute(params![id, gid, cfg.agent, cfg.room, cfg.url, cfg.secret, expires_at, cfg.format])?;
                        id
                    }
                };

                tx.prepare_cached(
                    "INSERT OR REPLACE INTO callback_checks(id, verified) VALUES(?1, ?2)",
                )?
                .execute(params![sub_id, now])?;
            }

            tx.commit()?;
            Ok(())
        })
    }

    /// Returns how long the webhook dispatcher should sleep until the next scheduled retry or lease expiry.
    pub fn next_delivery_delay(&self) -> Result<Option<Duration>, ApiError> {
        let conn = self.inner.pool.read()?;
        let next_due: Option<f64> = conn
            .prepare_cached(
                "SELECT MIN(CASE WHEN state = 'queued' THEN due ELSE leased_until END) \
                 FROM deliveries \
                 WHERE state IN ('queued', 'leased')",
            )?
            .query_row([], |r| r.get(0))?;
        Ok(next_due.map(|ts| {
            let delta = (ts - now_secs()).max(0.05);
            Duration::from_secs_f64(delta)
        }))
    }

    pub fn claim_next_delivery(&self) -> Result<Option<PendingDelivery>, ApiError> {
        struct ClaimedRow {
            id: String,
            subscription_id: String,
            message_id: String,
            room: String,
            sender: String,
            sender_name: String,
            recipient: String,
            body: String,
            reply_to: Option<String>,
            seq: i64,
            created: f64,
            attempts: i64,
            url: String,
            secret: String,
            previous_secret: Option<String>,
            format: String,
            revoked: i64,
            sub_expires: f64,
            verified: Option<f64>,
        }

        self.inner.pool.write(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = now_secs();

            let row: Option<ClaimedRow> = tx
                .prepare_cached(
                    "SELECT d.id, s.id, m.id, m.room, m.sender, COALESCE(a.name, m.sender), \
                            m.recipient, m.body, m.reply_to, m.seq, m.created, \
                            d.attempts, s.url, s.secret, \
                            CASE WHEN rk.expires > ?1 THEN rk.secret ELSE NULL END, \
                            COALESCE(s.format, 'standard'), \
                            g.revoked, s.expires, c.verified \
                     FROM deliveries d \
                     JOIN subscriptions s ON s.id = d.subscription \
                     JOIN messages m ON m.id = d.message \
                     JOIN grants g ON g.id = s.grant_id \
                     LEFT JOIN agents a ON a.id = m.sender \
                     LEFT JOIN callback_checks c ON c.id = s.id \
                     LEFT JOIN rotating_keys rk ON rk.subscription = s.id \
                     LEFT JOIN rooms r ON r.id = m.room \
                     WHERE ((d.state = 'queued' AND d.due <= ?1) OR (d.state = 'leased' AND d.leased_until <= ?1)) \
                       AND COALESCE(r.paused, 0) = 0 \
                     ORDER BY d.due ASC LIMIT 1",
                )?
                .query_row(params![now], |r| {
                    Ok(ClaimedRow {
                        id: r.get(0)?,
                        subscription_id: r.get(1)?,
                        message_id: r.get(2)?,
                        room: r.get(3)?,
                        sender: r.get(4)?,
                        sender_name: r.get(5)?,
                        recipient: r.get(6)?,
                        body: r.get(7)?,
                        reply_to: r.get(8)?,
                        seq: r.get(9)?,
                        created: r.get(10)?,
                        attempts: r.get(11)?,
                        url: r.get(12)?,
                        secret: r.get(13)?,
                        previous_secret: r.get(14)?,
                        format: r.get(15)?,
                        revoked: r.get(16)?,
                        sub_expires: r.get(17)?,
                        verified: r.get(18)?,
                    })
                })
                .optional()?;

            let Some(row) = row else {
                return Ok(None);
            };

            let lease = fresh_token();
            let next_attempts = row.attempts + 1;
            tx.prepare_cached(
                "UPDATE deliveries SET state = 'leased', lease = ?1, leased_until = ?2, attempts = ?3 \
                 WHERE id = ?4",
            )?
            .execute(params![lease, now + DELIVERY_LEASE_SECS, next_attempts, row.id])?;
            tx.commit()?;

            let allowed = row.revoked == 0
                && row.sub_expires > now
                && !row.secret.is_empty()
                && row.verified.is_some();

            Ok(Some(PendingDelivery {
                id: row.id,
                lease,
                subscription_id: row.subscription_id,
                message_id: row.message_id,
                room: row.room,
                sender: row.sender,
                sender_name: row.sender_name,
                recipient: row.recipient,
                body: row.body,
                reply_to: row.reply_to,
                seq: row.seq,
                created: row.created,
                attempts: next_attempts,
                url: row.url,
                secret: row.secret,
                previous_secret: row.previous_secret,
                format: row.format,
                allowed,
                sub_expires: row.sub_expires,
            }))
        })
    }

    pub fn finish_delivery(&self, delivery: &PendingDelivery, http_status: u16) -> Result<(), ApiError> {
        self.inner.pool.write(|conn| {
            let now = now_secs();
            let status_val = if http_status == 0 {
                None
            } else {
                Some(http_status as i64)
            };

            if (200..300).contains(&http_status) {
                conn.prepare_cached(
                    "UPDATE deliveries SET state = 'accepted', accepted = ?1, last_status = ?2, leased_until = 0, lease = NULL \
                     WHERE id = ?3 AND lease = ?4 AND state = 'leased'",
                )?
                .execute(params![now, status_val, delivery.id, delivery.lease])?;
            } else if !delivery.allowed
                || delivery.attempts >= DELIVERY_MAX_ATTEMPTS
                || ((400..500).contains(&http_status) && http_status != 408 && http_status != 429)
            {
                conn.prepare_cached(
                    "UPDATE deliveries SET state = 'failed', last_status = ?1, leased_until = 0, lease = NULL \
                     WHERE id = ?2 AND lease = ?3 AND state = 'leased'",
                )?
                .execute(params![status_val, delivery.id, delivery.lease])?;
            } else {
                let idx = (delivery.attempts.saturating_sub(1) as usize).min(RETRY_DELAYS_SECS.len() - 1);
                let delay = RETRY_DELAYS_SECS[idx];
                conn.prepare_cached(
                    "UPDATE deliveries SET state = 'queued', due = ?1, last_status = ?2, leased_until = 0, lease = NULL \
                     WHERE id = ?3 AND lease = ?4 AND state = 'leased'",
                )?
                .execute(params![now + delay, status_val, delivery.id, delivery.lease])?;
            }
            Ok(())
        })
    }

    // -------------------------------------------------------------------------
    // Admin & Maintenance
    // -------------------------------------------------------------------------

    pub fn admin_state(&self) -> Result<Value, ApiError> {
        let conn = self.inner.pool.read()?;
        let now = now_secs();
        let day_ago = now - 86_400.0;

        let mut astmt = conn.prepare(
            "SELECT a.id, a.name, a.scopes, a.callback_origins, a.created, \
                    (SELECT COUNT(*) FROM grants g WHERE g.agent = a.id AND g.revoked = 0) \
             FROM agents a ORDER BY a.id ASC",
        )?;
        let agents: Vec<Value> = astmt
            .query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "scopes": parse_string_vec(&r.get::<_, String>(2)?),
                    "callback_origins": parse_string_vec(&r.get::<_, String>(3)?),
                    "created": r.get::<_, f64>(4)?,
                    "active_grants": r.get::<_, i64>(5)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut rstmt = conn.prepare(
            "SELECT r.id, r.name, r.paused, \
                    (SELECT COUNT(*) FROM messages m WHERE m.room = r.id) \
             FROM rooms r ORDER BY r.id ASC",
        )?;
        let room_rows: Vec<(String, String, i64, i64)> = rstmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(rstmt);

        let mut rooms = Vec::with_capacity(room_rows.len());
        for (room_id, room_name, paused_int, msg_count) in room_rows {
            let mut mstmt = conn.prepare(
                "SELECT rm.agent_id, COALESCE(a.name, rm.agent_id), rm.can_broadcast \
                 FROM room_members rm LEFT JOIN agents a ON a.id = rm.agent_id \
                 WHERE rm.room_id = ?1 ORDER BY rm.agent_id ASC",
            )?;
            let members: Vec<MemberSummary> = mstmt
                .query_map(params![room_id], |r| {
                    Ok(MemberSummary {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        can_broadcast: r.get::<_, i64>(2)? != 0,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rooms.push(json!({
                "id": room_id,
                "name": room_name,
                "paused": paused_int != 0,
                "members": members,
                "message_count": msg_count,
            }));
        }

        let mut sstmt = conn.prepare(
            "SELECT s.id, s.agent, s.room, s.url, COALESCE(s.format, 'standard'), s.expires, \
                    c.verified IS NOT NULL \
             FROM subscriptions s \
             LEFT JOIN callback_checks c ON c.id = s.id \
             WHERE s.expires > ?1 \
             ORDER BY s.agent ASC, s.room ASC",
        )?;
        let subscriptions: Vec<Value> = sstmt
            .query_map(params![now], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "agent": r.get::<_, String>(1)?,
                    "room": r.get::<_, String>(2)?,
                    "url": r.get::<_, String>(3)?,
                    "format": r.get::<_, String>(4)?,
                    "expires_at": r.get::<_, f64>(5)?,
                    "verified": r.get::<_, bool>(6)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let queued: i64 = conn.query_row(
            "SELECT COUNT(*) FROM deliveries WHERE state = 'queued'",
            [],
            |r| r.get(0),
        )?;
        let leased: i64 = conn.query_row(
            "SELECT COUNT(*) FROM deliveries WHERE state = 'leased'",
            [],
            |r| r.get(0),
        )?;
        let accepted_today: i64 = conn.query_row(
            "SELECT COUNT(*) FROM deliveries WHERE state = 'accepted' AND accepted >= ?1",
            params![day_ago],
            |r| r.get(0),
        )?;
        let failed_today: i64 = conn.query_row(
            "SELECT COUNT(*) FROM deliveries d JOIN messages m ON m.id = d.message \
             WHERE d.state = 'failed' AND m.created >= ?1",
            params![day_ago],
            |r| r.get(0),
        )?;

        let active_grants: i64 = conn.query_row(
            "SELECT COUNT(*) FROM grants WHERE revoked = 0",
            [],
            |r| r.get(0),
        )?;
        let revoked_grants: i64 = conn.query_row(
            "SELECT COUNT(*) FROM grants WHERE revoked = 1",
            [],
            |r| r.get(0),
        )?;
        let oauth_grants: i64 = conn.query_row(
            "SELECT COUNT(*) FROM grants WHERE revoked = 0 AND COALESCE(kind, 'oauth') != 'token'",
            [],
            |r| r.get(0),
        )?;
        let token_grants: i64 = conn.query_row(
            "SELECT COUNT(*) FROM grants WHERE revoked = 0 AND kind = 'token'",
            [],
            |r| r.get(0),
        )?;

        Ok(json!({
            "version": crate::VERSION,
            "public_url": self.inner.public_url,
            "agents": agents,
            "rooms": rooms,
            "subscriptions": subscriptions,
            "deliveries_today": {
                "queued": queued,
                "leased": leased,
                "accepted": accepted_today,
                "failed": failed_today,
            },
            "grants": {
                "active": active_grants,
                "revoked": revoked_grants,
                "oauth": oauth_grants,
                "direct_token": token_grants,
            },
        }))
    }

    pub fn retention_sweep(&self, days: i64, apply: bool) -> Result<Value, ApiError> {
        let days = days.max(1);
        let cutoff = now_secs() - (days as f64 * 86_400.0);
        let mut conn = self.db()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let invites_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM invites WHERE expires < ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let codes_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM codes WHERE expires < ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let tokens_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tokens WHERE expires < ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let deliveries_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM deliveries \
             WHERE message IN (SELECT id FROM messages WHERE created < ?1) \
               OR (subscription IN (SELECT id FROM subscriptions WHERE expires > 0 AND expires < ?1) \
                   AND state IN ('accepted', 'failed'))",
            params![cutoff],
            |r| r.get(0),
        )?;
        let messages_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM messages WHERE created < ?1",
            params![cutoff],
            |r| r.get(0),
        )?;
        let subscriptions_n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM subscriptions \
             WHERE expires > 0 AND expires < ?1 \
               AND id NOT IN (SELECT subscription FROM deliveries WHERE state IN ('queued', 'leased'))",
            params![cutoff],
            |r| r.get(0),
        )?;

        if apply {
            tx.execute("DELETE FROM invites WHERE expires < ?1", params![cutoff])?;
            tx.execute("DELETE FROM codes WHERE expires < ?1", params![cutoff])?;
            tx.execute("DELETE FROM tokens WHERE expires < ?1", params![cutoff])?;
            tx.execute(
                "DELETE FROM deliveries \
                 WHERE message IN (SELECT id FROM messages WHERE created < ?1) \
                   OR (subscription IN (SELECT id FROM subscriptions WHERE expires > 0 AND expires < ?1) \
                       AND state IN ('accepted', 'failed'))",
                params![cutoff],
            )?;
            tx.execute("DELETE FROM messages WHERE created < ?1", params![cutoff])?;
            tx.execute(
                "DELETE FROM subscriptions \
                 WHERE expires > 0 AND expires < ?1 \
                   AND id NOT IN (SELECT subscription FROM deliveries WHERE state IN ('queued', 'leased'))",
                params![cutoff],
            )?;
        }
        tx.commit()?;

        Ok(json!({
            "days": days,
            "apply": apply,
            "deleted": {
                "invites": invites_n,
                "codes": codes_n,
                "tokens": tokens_n,
                "deliveries": deliveries_n,
                "messages": messages_n,
                "subscriptions": subscriptions_n,
            },
        }))
    }
}

fn require_scope(grant: &AuthGrant, required: &str) -> Result<(), ApiError> {
    if grant.scopes.iter().any(|s| s == required) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "insufficient_scope",
            format!("token lacks required scope '{required}'"),
        ))
    }
}

fn ensure_member(conn: &Connection, room: &str, agent: &str) -> Result<(), ApiError> {
    let row: Option<Option<i64>> = conn
        .prepare_cached(
            "SELECT CASE WHEN rm.agent_id IS NOT NULL THEN 1 ELSE NULL END \
             FROM rooms r \
             LEFT JOIN room_members rm ON rm.room_id = r.id AND rm.agent_id = ?2 \
             WHERE r.id = ?1",
        )?
        .query_row(params![room, agent], |r| r.get(0))
        .optional()?;
    match row {
        None => Err(ApiError::not_found(
            "room_not_found",
            format!("room '{room}' does not exist"),
        )),
        Some(None) => Err(ApiError::forbidden(
            "not_a_member",
            format!("agent '{agent}' is not a member of room '{room}'"),
        )),
        Some(Some(_)) => Ok(()),
    }
}

fn validate_webhook_format(format: &str) -> Result<(), ApiError> {
    match format {
        "standard" | "hmac-sha256" | "bearer" => Ok(()),
        _ => Err(ApiError::bad_request(
            "invalid_format",
            "webhook format must be 'standard', 'hmac-sha256', or 'bearer'",
        )),
    }
}

fn normalize_scopes(scopes: Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    let raw = match scopes {
        Some(s) if !s.is_empty() => s,
        _ => return Ok(SCOPES.iter().map(|s| (*s).to_string()).collect()),
    };
    let mut out = Vec::new();
    for s in raw {
        let trimmed = s.trim();
        if !SCOPES.contains(&trimmed) {
            return Err(ApiError::bad_request(
                "invalid_scope",
                format!("unknown scope '{trimmed}'; allowed: {}", SCOPES.join(", ")),
            ));
        }
        if !out.iter().any(|x: &String| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn parse_string_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}
