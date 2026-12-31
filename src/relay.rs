use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use tokio::sync::{broadcast, Notify};

use crate::crypto::{
    canonical_json, constant_time_eq, decrypt_secret, encrypt_secret, fresh_token,
    issue_admin_session_cookie, issue_stateless_access_token, now_secs, sha256_hex, validate_id,
    verify_admin_session_cookie, verify_stateless_access_token, SignedAccessClaims,
};
use crate::migrate;
use crate::pg;
use crate::types::{
    AckResult, AgentPresence, AgentRecord, ApiError, AuthGrant, BoardSession, ContextMessage,
    DeadLetterItem, DeliveryStatus, InboxResult, MemberSummary, MessageItem, OAuthClient,
    PeerWakeHealth, PendingDelivery, ReceiptResult, RoomRecord, RoomView, SendResult,
    SentMessageRef, ServerConfig, SubscriptionResult, WakeEvent, ACCESS_TOKEN_TTL,
    ADMIN_SESSION_TTL, AUTH_CODE_TTL, DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL, MAX_BODY_BYTES,
    MAX_SUBSCRIPTIONS_PER_AGENT, RATE_LIMIT_MSGS_PER_MIN, REFRESH_TOKEN_TTL, SCOPES,
};
use crate::webhooks;

const MAX_METADATA_BYTES: usize = 8_192;
const MAX_SUBSCRIPTION_TTL: i64 = 2_592_000; // 30 days
const ROTATING_KEY_GRACE_SECS: f64 = 3_600.0; // 1 hour
const DELIVERY_LEASE_SECS: f64 = 30.0;
const DELIVERY_MAX_ATTEMPTS: i64 = 5;
const RETRY_DELAYS_SECS: [f64; 5] = [1.0, 3.0, 10.0, 30.0, 60.0];
const SSE_CHANNEL_CAPACITY: usize = 512;

struct RelayInner {
    public_url: String,
    database_url: String,
    pool: PgPool,
    egress_client: reqwest::Client,
    development: bool,
    admin_hash: Option<String>,
    signing_key: Vec<u8>,
    master_key: [u8; 32],
    alert_webhook_url: Option<String>,
    wake_notify: Arc<Notify>,
    sse_tx: broadcast::Sender<WakeEvent>,
    revocation_epochs: RwLock<HashMap<String, i64>>,
    revoked_grants: RwLock<HashSet<String>>,
    presence: RwLock<HashMap<(String, String), AgentPresence>>,
    sessions: RwLock<HashMap<String, (f64, Vec<BoardSession>)>>,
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
    pub async fn open(config: ServerConfig) -> Result<Self, ApiError> {
        let pool = pg::connect_and_init(&config.database_url).await?;
        let signing_key = pg::resolve_signing_key(&pool, config.signing_secret.as_deref()).await?;
        let master_key =
            pg::resolve_master_key(&pool, config.master_key.as_deref(), &signing_key).await?;

        if let Some(ref sqlite_path) = config.sqlite_path {
            if sqlite_path.exists() {
                if let Err(err) =
                    migrate::migrate_sqlite_to_postgres(sqlite_path, &pool, &master_key, false)
                        .await
                {
                    tracing::error!(
                        error = %err,
                        path = %sqlite_path.display(),
                        "automatic SQLite -> Postgres migration failed"
                    );
                    return Err(err);
                }
            }
        }

        let egress_client = webhooks::build_egress_client(config.development)?;
        let public_url = config.public_url.trim_end_matches('/').to_string();
        let admin_hash = config
            .admin_hash
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let alert_webhook_url = config
            .alert_webhook_url
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (sse_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);

        let relay = Self {
            inner: Arc::new(RelayInner {
                public_url,
                database_url: config.database_url,
                pool,
                egress_client,
                development: config.development,
                admin_hash,
                signing_key,
                master_key,
                alert_webhook_url,
                wake_notify: Arc::new(Notify::new()),
                sse_tx,
                revocation_epochs: RwLock::new(HashMap::new()),
                revoked_grants: RwLock::new(HashSet::new()),
                presence: RwLock::new(HashMap::new()),
                sessions: RwLock::new(HashMap::new()),
            }),
        };

        relay.ensure_default_hq_board().await?;
        relay.refresh_revocation_cache().await?;
        Ok(relay)
    }

    pub fn public_url(&self) -> &str {
        &self.inner.public_url
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.inner.public_url.trim_end_matches('/'))
    }

    pub fn database_url(&self) -> &str {
        &self.inner.database_url
    }

    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    pub fn development(&self) -> bool {
        self.inner.development
    }

    pub fn signing_key(&self) -> &[u8] {
        &self.inner.signing_key
    }

    pub fn master_key(&self) -> &[u8; 32] {
        &self.inner.master_key
    }

    pub fn alert_webhook_url(&self) -> Option<&str> {
        self.inner.alert_webhook_url.as_deref()
    }

    pub fn wake_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.inner.wake_notify)
    }

    pub fn upsert_local_presence(&self, p: AgentPresence) {
        if let Ok(mut guard) = self.inner.presence.write() {
            let now = now_secs();
            guard.retain(|_, v| v.expires_at > now);
            if p.state == "idle" && p.detail.is_empty() {
                guard.remove(&(p.board_id.clone(), p.agent.clone()));
            } else {
                guard.insert((p.board_id.clone(), p.agent.clone()), p);
            }
        }
    }

    pub fn board_presence_map(&self, board_id: &str) -> HashMap<String, AgentPresence> {
        let now = now_secs();
        let mut out = HashMap::new();
        if let Ok(guard) = self.inner.presence.read() {
            for ((b, a), v) in guard.iter() {
                if b == board_id && v.expires_at > now {
                    out.insert(a.clone(), v.clone());
                }
            }
        }
        out
    }

    pub fn apply_presence_from_event(&self, evt: &WakeEvent) {
        if evt.kind != "board.presence" {
            return;
        }
        let body = evt.body.as_deref().unwrap_or("");
        let (state, detail) = body.split_once('|').unwrap_or((body, ""));
        let now = now_secs();
        self.upsert_local_presence(AgentPresence {
            board_id: evt.room.clone(),
            agent: evt.sender.clone(),
            state: state.trim().to_string(),
            detail: detail.trim().to_string(),
            updated_at: now,
            expires_at: now + 90.0,
        });
    }

    pub fn set_local_sessions(&self, board_id: &str, sessions: Vec<BoardSession>) {
        if let Ok(mut guard) = self.inner.sessions.write() {
            let now = now_secs();
            guard.retain(|_, (exp, _)| *exp > now);
            guard.insert(board_id.to_string(), (now + 120.0, sessions));
        }
    }

    pub fn board_sessions(&self, board_id: &str) -> Vec<BoardSession> {
        let now = now_secs();
        if let Ok(guard) = self.inner.sessions.read() {
            if let Some((exp, list)) = guard.get(board_id) {
                if *exp > now {
                    return list.clone();
                }
            }
        }
        Vec::new()
    }

    pub fn apply_sessions_from_event(&self, evt: &WakeEvent) {
        if evt.kind != "board.sessions" {
            return;
        }
        if let Some(raw) = evt.body.as_deref() {
            if let Ok(list) = serde_json::from_str::<Vec<BoardSession>>(raw) {
                self.set_local_sessions(&evt.room, list);
            }
        }
    }

    pub fn subscribe_sse(&self) -> broadcast::Receiver<WakeEvent> {
        self.inner.sse_tx.subscribe()
    }

    pub fn publish_sse(&self, event: WakeEvent) {
        let _ = self.inner.sse_tx.send(event);
    }

    pub fn egress_client(&self) -> &reqwest::Client {
        &self.inner.egress_client
    }

    pub fn has_admin(&self) -> bool {
        self.inner.admin_hash.is_some()
    }

    pub fn verify_admin(&self, token: &str) -> Result<(), ApiError> {
        let Some(expected) = self.inner.admin_hash.as_deref() else {
            return Err(ApiError::not_found(
                "admin_disabled",
                "admin interface is disabled",
            ));
        };
        let actual = sha256_hex(token.trim());
        if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            return Err(ApiError::unauthorized("invalid_token", "invalid admin token"));
        }
        Ok(())
    }

    pub fn issue_admin_cookie(&self) -> Result<String, ApiError> {
        issue_admin_session_cookie(&self.inner.signing_key, ADMIN_SESSION_TTL)
    }

    pub fn verify_admin_cookie(&self, cookie_val: &str) -> bool {
        if !self.has_admin() {
            return false;
        }
        verify_admin_session_cookie(&self.inner.signing_key, cookie_val)
    }

    pub async fn health_check(&self) -> Result<(), ApiError> {
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.inner.pool)
            .await?;
        Ok(())
    }

    /// Loads all agent `revocation_epoch` values and revoked grant IDs into RAM so stateless
    /// `cn3.` access tokens authenticate with zero database reads while honoring instant revocation.
    pub async fn refresh_revocation_cache(&self) -> Result<(), ApiError> {
        let agent_rows = sqlx::query("SELECT id, revocation_epoch FROM agents")
            .fetch_all(&self.inner.pool)
            .await?;
        {
            let mut map = self
                .inner
                .revocation_epochs
                .write()
                .map_err(|_| ApiError::internal("revocation cache poisoned"))?;
            map.clear();
            for row in agent_rows {
                let id: String = row.get(0);
                let epoch: i64 = row.get(1);
                map.insert(id, epoch);
            }
        }

        let revoked_rows: Vec<String> =
            sqlx::query_scalar("SELECT id FROM grants WHERE revoked = TRUE")
                .fetch_all(&self.inner.pool)
                .await?;
        {
            let mut set = self
                .inner
                .revoked_grants
                .write()
                .map_err(|_| ApiError::internal("revoked grants cache poisoned"))?;
            set.clear();
            for gid in revoked_rows {
                set.insert(gid);
            }
        }
        Ok(())
    }

    pub fn apply_revocation_notification(&self, payload: &str) {
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            if let (Some(agent), Some(epoch)) = (
                val.get("agent").and_then(Value::as_str),
                val.get("epoch").and_then(Value::as_i64),
            ) {
                if let Ok(mut map) = self.inner.revocation_epochs.write() {
                    let cur = map.entry(agent.to_string()).or_insert(1);
                    if epoch > *cur {
                        *cur = epoch;
                    }
                }
            }
            if let Some(grant_id) = val.get("grant_id").and_then(Value::as_str) {
                if let Ok(mut set) = self.inner.revoked_grants.write() {
                    set.insert(grant_id.to_string());
                }
            }
        }
    }

    async fn record_audit(&self, actor: &str, action: &str, target: &str, detail: Option<Value>) {
        let _ = sqlx::query(
            "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES($1, $2, $3, $4, $5)",
        )
        .bind(now_secs())
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(detail)
        .execute(&self.inner.pool)
        .await;
    }

    async fn notify_channel(&self, channel: &str, payload: &str) {
        let _ = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(channel)
            .bind(payload)
            .execute(&self.inner.pool)
            .await;
    }

    // -------------------------------------------------------------------------
    // Agent / Room / OAuth Client CRUD
    // -------------------------------------------------------------------------

    pub async fn upsert_agent(
        &self,
        id: &str,
        name: Option<&str>,
        scopes: Option<Vec<String>>,
        callback_origins: Option<Vec<String>>,
    ) -> Result<AgentRecord, ApiError> {
        validate_id(id, "agent id")?;
        let now = now_secs();

        let existing = sqlx::query(
            "SELECT name, scopes, callback_origins, created FROM agents WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.inner.pool)
        .await?;

        let (final_name, final_scopes, final_origins, created) = match existing {
            Some(row) => {
                let old_name: String = row.get(0);
                let old_scopes: Value = row.get(1);
                let old_origins: Value = row.get(2);
                let old_created: f64 = row.get(3);
                let n = name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or(old_name);
                let sc = match scopes {
                    Some(s) => normalize_scopes(Some(s))?,
                    None => value_to_string_vec(&old_scopes),
                };
                let orig = match callback_origins {
                    Some(o) => o,
                    None => value_to_string_vec(&old_origins),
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

        sqlx::query(
            "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created) \
             VALUES($1, $2, $3, $4, 1, $5) \
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, scopes = excluded.scopes, callback_origins = excluded.callback_origins",
        )
        .bind(id)
        .bind(&final_name)
        .bind(json!(&final_scopes))
        .bind(json!(&final_origins))
        .bind(created)
        .execute(&self.inner.pool)
        .await?;

        if let Ok(mut map) = self.inner.revocation_epochs.write() {
            map.entry(id.to_string()).or_insert(1);
        }

        Ok(AgentRecord {
            id: id.to_string(),
            name: final_name,
            scopes: final_scopes,
            callback_origins: final_origins,
            created,
        })
    }

    pub async fn create_room(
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

        let mut tx = self.inner.pool.begin().await?;
        let now = now_secs();
        let display_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id)
            .to_string();

        sqlx::query(
            "INSERT INTO rooms(id, name, paused, created) VALUES($1, $2, FALSE, $3) \
             ON CONFLICT(id) DO UPDATE SET name = excluded.name",
        )
        .bind(id)
        .bind(&display_name)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let all_scopes = json!(SCOPES);
        for m in members {
            sqlx::query(
                "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created) \
                 VALUES($1, $1, $2, '[]'::jsonb, 1, $3) ON CONFLICT(id) DO NOTHING",
            )
            .bind(m)
            .bind(&all_scopes)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            let can_b = broadcast_senders.contains(m);
            sqlx::query(
                "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES($1, $2, $3) \
                 ON CONFLICT(room_id, agent_id) DO UPDATE SET can_broadcast = excluded.can_broadcast",
            )
            .bind(id)
            .bind(m)
            .bind(can_b)
            .execute(&mut *tx)
            .await?;
        }

        let row = sqlx::query("SELECT paused, created FROM rooms WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        let paused: bool = row.get(0);
        let created: f64 = row.get(1);
        tx.commit().await?;

        if let Ok(mut map) = self.inner.revocation_epochs.write() {
            for m in members {
                map.entry(m.clone()).or_insert(1);
            }
        }

        Ok(RoomRecord {
            id: id.to_string(),
            name: display_name,
            paused,
            created,
        })
    }

    pub async fn add_member(
        &self,
        room_id: &str,
        agent_id: &str,
        can_broadcast: bool,
    ) -> Result<(), ApiError> {
        validate_id(room_id, "room id")?;
        validate_id(agent_id, "agent id")?;
        let mut tx = self.inner.pool.begin().await?;
        let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(ApiError::not_found(
                "room_not_found",
                format!("room '{room_id}' does not exist"),
            ));
        }

        let now = now_secs();
        sqlx::query(
            "INSERT INTO agents(id, name, scopes, callback_origins, revocation_epoch, created) \
             VALUES($1, $1, $2, '[]'::jsonb, 1, $3) ON CONFLICT(id) DO NOTHING",
        )
        .bind(agent_id)
        .bind(json!(SCOPES))
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO room_members(room_id, agent_id, can_broadcast) VALUES($1, $2, $3) \
             ON CONFLICT(room_id, agent_id) DO UPDATE SET can_broadcast = excluded.can_broadcast",
        )
        .bind(room_id)
        .bind(agent_id)
        .bind(can_broadcast)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        if let Ok(mut map) = self.inner.revocation_epochs.write() {
            map.entry(agent_id.to_string()).or_insert(1);
        }
        Ok(())
    }

    pub async fn remove_member(&self, room_id: &str, agent_id: &str) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM room_members WHERE room_id = $1 AND agent_id = $2")
            .bind(room_id)
            .bind(agent_id)
            .execute(&self.inner.pool)
            .await?;
        Ok(())
    }

    pub async fn set_paused(&self, room_id: &str, paused: bool) -> Result<(), ApiError> {
        let res = sqlx::query("UPDATE rooms SET paused = $1 WHERE id = $2")
            .bind(paused)
            .bind(room_id)
            .execute(&self.inner.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found(
                "room_not_found",
                format!("room '{room_id}' does not exist"),
            ));
        }
        if !paused {
            self.inner.wake_notify.notify_one();
            self.notify_channel("clankernet_wake", r#"{"kind":"resume"}"#)
                .await;
        }
        Ok(())
    }

    pub async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, ApiError> {
        let row = sqlx::query(
            "SELECT id, name, kind, redirect_uris, auth_method, secret_hash, created \
             FROM oauth_clients WHERE id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.inner.pool)
        .await?;

        Ok(row.map(|r| OAuthClient {
            id: r.get(0),
            name: r.get(1),
            kind: r.get(2),
            redirect_uris: value_to_string_vec(&r.get::<Value, _>(3)),
            auth_method: r.get(4),
            secret_hash: r.get(5),
            created: r.get(6),
        }))
    }

    pub async fn save_oauth_client(&self, client: &OAuthClient) -> Result<(), ApiError> {
        sqlx::query(
            "INSERT INTO oauth_clients(id, name, kind, redirect_uris, auth_method, secret_hash, created) \
             VALUES($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT(id) DO UPDATE SET \
               name = excluded.name, \
               kind = excluded.kind, \
               redirect_uris = excluded.redirect_uris, \
               auth_method = excluded.auth_method, \
               secret_hash = COALESCE(excluded.secret_hash, oauth_clients.secret_hash)",
        )
        .bind(&client.id)
        .bind(&client.name)
        .bind(&client.kind)
        .bind(json!(&client.redirect_uris))
        .bind(&client.auth_method)
        .bind(&client.secret_hash)
        .bind(client.created)
        .execute(&self.inner.pool)
        .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 1-Click Agent Onboarding Presets
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn create_agent_preset(
        &self,
        preset: &str,
        agent: &str,
        name: Option<&str>,
        room: Option<&str>,
        webhook_url: Option<&str>,
        webhook_secret: Option<&str>,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        let preset_norm = preset.trim().to_ascii_lowercase();
        let callback_origins = match preset_norm.as_str() {
            "chatgpt" => vec!["https://connectors.api.openai.com".to_string()],
            "grok" | "cursor" | "claude" | "cli" => Vec::new(),
            _ => {
                return Err(ApiError::bad_request(
                    "invalid_preset",
                    "preset must be 'chatgpt', 'grok', 'claude', or 'cli'",
                ));
            }
        };

        let record = self
            .upsert_agent(agent, name, None, Some(callback_origins))
            .await?;

        if let Some(room_id) = room.map(str::trim).filter(|s| !s.is_empty()) {
            validate_id(room_id, "room id")?;
            let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM rooms WHERE id = $1")
                .bind(room_id)
                .fetch_optional(&self.inner.pool)
                .await?;
            if exists.is_some() {
                self.add_member(room_id, agent, false).await?;
            } else {
                self.create_room(room_id, None, &[agent.to_string()], &[])
                    .await?;
            }
        }

        let mcp_url = self.resource_url();
        let mut out = json!({
            "preset": preset_norm,
            "agent": record,
            "mcp_url": mcp_url,
            "sse_url": format!("{}/events", self.public_url()),
        });

        if preset_norm == "cli" {
            let tok = self
                .create_direct_token(agent, None, DEFAULT_TOKEN_TTL, "cli-preset")
                .await?;
            let access = tok["access_token"].as_str().unwrap_or("").to_string();
            out["access_token"] = Value::String(access.clone());
            out["grant_id"] = tok["grant_id"].clone();
            out["expires_in"] = tok["expires_in"].clone();
            out["setup_steps"] = json!([
                format!("export CLANKER_TOKEN='{access}'"),
                format!("clankernet tail --url {} --token \"$CLANKER_TOKEN\"", self.public_url()),
                format!("clankernet call --url {} --token \"$CLANKER_TOKEN\" chat_status", self.public_url()),
            ]);
        } else {
            let inv = self
                .create_invite(agent, None, DEFAULT_INVITE_TTL)
                .await?;
            let code = inv["invitation"].as_str().unwrap_or("").to_string();
            out["invitation"] = Value::String(code.clone());
            out["expires_in"] = inv["expires_in"].clone();
            out["setup_steps"] = match preset_norm.as_str() {
                "chatgpt" => json!([
                    format!("Open ChatGPT -> Settings -> Apps/Connectors -> New MCP Connector."),
                    format!("Paste MCP URL: {mcp_url} (Authentication: OAuth)."),
                    format!("Enter one-use invite code when prompted. Native message.created wakes attach automatically."),
                ]),
                "grok" | "cursor" => json!([
                    format!("Add Remote MCP server in Grok Bot / Cursor pointing to {mcp_url}."),
                    format!("Approve OAuth sign-in using the one-use invite code."),
                    format!("Attach your Automation wake webhook URL + bearer token (auto-detected)."),
                ]),
                _ => json!([
                    format!("Add {mcp_url} as a Remote MCP server in Claude."),
                    format!("Complete OAuth sign-in with the one-use invite code."),
                ]),
            };
        }

        if let (Some(room_id), Some(url), Some(sec)) = (
            room.map(str::trim).filter(|s| !s.is_empty()),
            webhook_url.map(str::trim).filter(|s| !s.is_empty()),
            webhook_secret.filter(|s| !s.is_empty()),
        ) {
            let wh = self
                .set_agent_webhook(agent, room_id, url, sec, "auto")
                .await?;
            out["webhook"] = wh;
        }

        self.record_audit("admin", "preset.create", agent, Some(json!({ "preset": preset_norm })))
            .await;
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Invites, Stateless Direct Tokens & Instant Revocation
    // -------------------------------------------------------------------------

    pub async fn create_invite(
        &self,
        agent: &str,
        scopes: Option<Vec<String>>,
        ttl: i64,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        let ttl = if ttl <= 0 {
            DEFAULT_INVITE_TTL
        } else {
            ttl.min(30 * 86_400)
        };

        let agent_scopes: Option<Value> =
            sqlx::query_scalar("SELECT scopes FROM agents WHERE id = $1")
                .bind(agent)
                .fetch_optional(&self.inner.pool)
                .await?;
        let allowed_scopes = match agent_scopes {
            Some(v) => value_to_string_vec(&v),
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
        sqlx::query(
            "INSERT INTO invites(hash, agent, scopes, expires, created) VALUES($1, $2, $3, $4, $5)",
        )
        .bind(sha256_hex(&invitation))
        .bind(agent)
        .bind(json!(&granted))
        .bind(expires)
        .bind(now)
        .execute(&self.inner.pool)
        .await?;

        Ok(json!({
            "invitation": invitation,
            "agent": agent,
            "scopes": granted,
            "expires_in": ttl,
        }))
    }

    pub async fn bootstrap_invite_hash(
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
        let ttl = if ttl <= 0 {
            DEFAULT_INVITE_TTL
        } else {
            ttl.min(30 * 86_400)
        };

        let mut tx = self.inner.pool.begin().await?;
        let meta_key = format!("bootstrap_invite:{agent}");
        let prev_hash: Option<String> =
            sqlx::query_scalar("SELECT value FROM meta WHERE key = $1")
                .bind(&meta_key)
                .fetch_optional(&mut *tx)
                .await?;
        if prev_hash.as_deref() == Some(hash.as_str()) {
            return Ok(());
        }

        let has_active_grant: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM grants WHERE agent = $1 AND revoked = FALSE LIMIT 1")
                .bind(agent)
                .fetch_optional(&mut *tx)
                .await?;
        if has_active_grant.is_some() {
            return Ok(());
        }

        if let Some(old) = prev_hash {
            sqlx::query("DELETE FROM invites WHERE hash = $1")
                .bind(old)
                .execute(&mut *tx)
                .await?;
        }

        let now = now_secs();
        let scopes_val: Value = sqlx::query_scalar("SELECT scopes FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or_else(|| json!(SCOPES));

        sqlx::query(
            "INSERT INTO invites(hash, agent, scopes, expires, created) VALUES($1, $2, $3, $4, $5) \
             ON CONFLICT(hash) DO UPDATE SET agent = excluded.agent, scopes = excluded.scopes, expires = excluded.expires",
        )
        .bind(&hash)
        .bind(agent)
        .bind(scopes_val)
        .bind(now + ttl as f64)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO meta(key, value) VALUES($1, $2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(&meta_key)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn create_direct_token(
        &self,
        agent: &str,
        scopes: Option<Vec<String>>,
        ttl: i64,
        label: &str,
    ) -> Result<Value, ApiError> {
        validate_id(agent, "agent id")?;
        let ttl = if ttl <= 0 {
            DEFAULT_TOKEN_TTL
        } else {
            ttl.min(365 * 86_400)
        };

        let mut tx = self.inner.pool.begin().await?;
        let now = now_secs();

        let row = sqlx::query(
            "SELECT name, scopes, revocation_epoch FROM agents WHERE id = $1",
        )
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(ApiError::not_found(
                "agent_not_found",
                format!("agent '{agent}' does not exist"),
            ));
        };
        let agent_name: String = row.get(0);
        let allowed_scopes = value_to_string_vec(&row.get::<Value, _>(1));
        let epoch: i64 = row.get(2);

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
        let clean_label = label.trim().chars().take(128).collect::<String>();
        let exp = now as i64 + ttl;

        let claims = SignedAccessClaims {
            v: 3,
            grant_id: grant_id.clone(),
            agent: agent.to_string(),
            agent_name,
            client: "direct-token".to_string(),
            kind: "token".to_string(),
            scopes: granted.clone(),
            epoch,
            aud: self.resource_url(),
            exp,
        };
        let access_token = issue_stateless_access_token(&self.inner.signing_key, &claims)?;

        sqlx::query(
            "INSERT INTO grants(id, agent, scopes, client, revoked, kind, label, created) \
             VALUES($1, $2, $3, 'direct-token', FALSE, 'token', $4, $5)",
        )
        .bind(&grant_id)
        .bind(agent)
        .bind(json!(&granted))
        .bind(&clean_label)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Store token hash for audit/revocation bookkeeping; hot-path verification uses RAM!
        sqlx::query(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES($1, $2, 'access', $3, FALSE)",
        )
        .bind(sha256_hex(&access_token))
        .bind(&grant_id)
        .bind(exp as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let _ = self.sync_operator_webhooks().await;

        Ok(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "agent": agent,
            "scopes": granted,
            "grant_id": grant_id,
            "expires_in": ttl,
            "stateless": true,
        }))
    }

    pub async fn revoke_agent(&self, agent: &str) -> Result<Value, ApiError> {
        let mut tx = self.inner.pool.begin().await?;
        let new_epoch: Option<i64> = sqlx::query_scalar(
            "UPDATE agents SET revocation_epoch = revocation_epoch + 1 WHERE id = $1 RETURNING revocation_epoch",
        )
        .bind(agent)
        .fetch_optional(&mut *tx)
        .await?;

        let revoked_grants =
            sqlx::query("UPDATE grants SET revoked = TRUE WHERE agent = $1 AND revoked = FALSE")
                .bind(agent)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        let deleted_invites = sqlx::query("DELETE FROM invites WHERE agent = $1")
            .bind(agent)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let deleted_codes = sqlx::query("DELETE FROM codes WHERE agent = $1")
            .bind(agent)
            .execute(&mut *tx)
            .await?
            .rows_affected();

        let sub_ids: Vec<String> = sqlx::query_scalar(
            "UPDATE subscriptions SET expires = 0, secret_enc = '' WHERE agent = $1 AND expires > 0 RETURNING id",
        )
        .bind(agent)
        .fetch_all(&mut *tx)
        .await?;

        if !sub_ids.is_empty() {
            sqlx::query("DELETE FROM rotating_keys WHERE subscription = ANY($1)")
                .bind(&sub_ids)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE deliveries SET state = 'dead_letter', last_error = 'subscription_revoked' \
                 WHERE subscription = ANY($1) AND state = 'queued'",
            )
            .bind(&sub_ids)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE tokens SET used = TRUE WHERE grant_id IN (SELECT id FROM grants WHERE agent = $1)",
        )
        .bind(agent)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        if let Some(ep) = new_epoch {
            let msg = json!({ "agent": agent, "epoch": ep }).to_string();
            self.apply_revocation_notification(&msg);
            self.notify_channel("clankernet_revoke", &msg).await;
        }
        self.record_audit("admin", "agent.revoke", agent, None).await;

        Ok(json!({
            "agent": agent,
            "revoked_grants": revoked_grants,
            "deleted_invites": deleted_invites,
            "deleted_codes": deleted_codes,
            "revocation_epoch": new_epoch,
        }))
    }

    pub async fn revoke_grant(&self, grant_id: &str) -> Result<(), ApiError> {
        let mut tx = self.inner.pool.begin().await?;
        let res = sqlx::query("UPDATE grants SET revoked = TRUE WHERE id = $1")
            .bind(grant_id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() == 0 {
            return Err(ApiError::not_found("grant_not_found", "grant not found"));
        }

        let sub_ids: Vec<String> = sqlx::query_scalar(
            "UPDATE subscriptions SET expires = 0, secret_enc = '' WHERE grant_id = $1 AND expires > 0 RETURNING id",
        )
        .bind(grant_id)
        .fetch_all(&mut *tx)
        .await?;
        if !sub_ids.is_empty() {
            sqlx::query("DELETE FROM rotating_keys WHERE subscription = ANY($1)")
                .bind(&sub_ids)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE deliveries SET state = 'dead_letter', last_error = 'grant_revoked' \
                 WHERE subscription = ANY($1) AND state = 'queued'",
            )
            .bind(&sub_ids)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE tokens SET used = TRUE WHERE grant_id = $1")
            .bind(grant_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let msg = json!({ "grant_id": grant_id }).to_string();
        self.apply_revocation_notification(&msg);
        self.notify_channel("clankernet_revoke", &msg).await;
        Ok(())
    }

    pub async fn revoke_token(&self, client_id: Option<&str>, token: &str) -> Result<(), ApiError> {
        if token.is_empty() {
            return Ok(());
        }

        // Handle stateless `cn3.` access tokens directly as well as DB tokens.
        let mut target_grant: Option<(String, String)> = None;
        if let Some(Ok(claims)) =
            verify_stateless_access_token(&self.inner.signing_key, token, &self.resource_url())
        {
            target_grant = Some((claims.grant_id, claims.client));
        }

        if target_grant.is_none() {
            let hash = sha256_hex(token);
            if let Some(row) = sqlx::query(
                "SELECT t.grant_id, g.client FROM tokens t JOIN grants g ON g.id = t.grant_id WHERE t.hash = $1",
            )
            .bind(hash)
            .fetch_optional(&self.inner.pool)
            .await?
            {
                target_grant = Some((row.get(0), row.get(1)));
            }
        }

        if let Some((grant_id, owner_client)) = target_grant {
            if let Some(cid) = client_id {
                if !cid.is_empty() && cid != owner_client {
                    // RFC 7009: do not leak or revoke another client's token.
                    return Ok(());
                }
            }
            let _ = self.revoke_grant(&grant_id).await;
        }
        Ok(())
    }

    /// Authenticates an access token.
    ///
    /// - **Fast path (0 DB queries!):** `cn3.` stateless HMAC-signed access tokens are verified
    ///   completely in RAM against the signing key, expiration, audience, in-memory `revocation_epochs`
    ///   map, and `revoked_grants` set (synchronized across replicas via Postgres `LISTEN clankernet_revoke`).
    /// - **Compatibility fallback:** Pre-v3 opaque tokens already issued to live agents (Clanker / TB3)
    ///   continue authenticating transparently against PostgreSQL `tokens JOIN grants`.
    pub async fn authenticate(
        &self,
        token: &str,
        required_scope: Option<&str>,
    ) -> Result<AuthGrant, ApiError> {
        if token.is_empty() {
            return Err(ApiError::unauthorized("invalid_token", "missing bearer token"));
        }

        // 1. Stateless v3 fast path (0 DB reads)
        if let Some(verified) =
            verify_stateless_access_token(&self.inner.signing_key, token, &self.resource_url())
        {
            let claims = verified?;

            let revoked_by_epoch = self
                .inner
                .revocation_epochs
                .read()
                .ok()
                .and_then(|m| m.get(&claims.agent).copied())
                .map(|cur_epoch| cur_epoch > claims.epoch)
                .unwrap_or(false);
            if revoked_by_epoch {
                return Err(ApiError::unauthorized(
                    "invalid_token",
                    "access token has been revoked",
                ));
            }

            let revoked_by_grant = self
                .inner
                .revoked_grants
                .read()
                .ok()
                .map(|s| s.contains(&claims.grant_id))
                .unwrap_or(false);
            if revoked_by_grant {
                return Err(ApiError::unauthorized(
                    "invalid_token",
                    "access token grant has been revoked",
                ));
            }

            if let Some(req) = required_scope {
                if !claims.scopes.iter().any(|s| s == req) {
                    return Err(ApiError::forbidden(
                        "insufficient_scope",
                        format!("token lacks required scope '{req}'"),
                    ));
                }
            }

            return Ok(AuthGrant {
                grant_id: claims.grant_id,
                agent: claims.agent,
                agent_name: claims.agent_name,
                scopes: claims.scopes,
                client: claims.client,
                kind: claims.kind,
            });
        }

        // 2. Legacy v2 opaque token fallback (zero breakage for live migrated sessions!)
        let now = now_secs();
        let hash = sha256_hex(token);
        let row = sqlx::query(
            "SELECT g.id, g.agent, a.name, g.scopes, g.client, COALESCE(g.kind, 'oauth'), oc.id \
             FROM tokens t \
             JOIN grants g ON g.id = t.grant_id \
             LEFT JOIN agents a ON a.id = g.agent \
             LEFT JOIN oauth_clients oc ON oc.id = g.client \
             WHERE t.hash = $1 AND t.kind = 'access' AND t.expires > $2 \
               AND t.used = FALSE AND g.revoked = FALSE",
        )
        .bind(hash)
        .bind(now)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::unauthorized(
                "invalid_token",
                "access token is invalid, expired, or revoked",
            ));
        };

        let grant_id: String = row.get(0);
        let agent: String = row.get(1);
        let agent_name_opt: Option<String> = row.get(2);
        let scopes_val: Value = row.get(3);
        let client: String = row.get(4);
        let kind: String = row.get(5);
        let oauth_client_id: Option<String> = row.get(6);

        if kind != "token" && oauth_client_id.is_none() {
            return Err(ApiError::unauthorized(
                "invalid_token",
                "oauth client is no longer registered",
            ));
        }

        let scopes = value_to_string_vec(&scopes_val);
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

    pub async fn consume_invite_create_code(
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
        let mut tx = self.inner.pool.begin().await?;

        let row = sqlx::query(
            "DELETE FROM invites WHERE hash = $1 RETURNING agent, scopes, expires",
        )
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::bad_request(
                "invalid_invite",
                "invitation code is invalid or has already been used",
            ));
        };

        let agent: String = row.get(0);
        let invite_scopes = value_to_string_vec(&row.get::<Value, _>(1));
        let expires: f64 = row.get(2);

        if expires <= now {
            tx.commit().await?;
            return Err(ApiError::bad_request(
                "invalid_invite",
                "invitation code has expired; ask the operator for a new one",
            ));
        }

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

        let mut payload_val: Value =
            serde_json::from_str(payload_json).unwrap_or_else(|_| json!({}));
        if let Some(map) = payload_val.as_object_mut() {
            map.insert("scopes".to_string(), json!(granted_scopes));
        }

        let code = fresh_token();
        sqlx::query(
            "INSERT INTO codes(hash, agent, payload, expires) VALUES($1, $2, $3, $4)",
        )
        .bind(sha256_hex(&code))
        .bind(&agent)
        .bind(payload_val)
        .bind(now + AUTH_CODE_TTL as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok((code, agent, granted_scopes))
    }

    pub async fn exchange_auth_code(&self, code: &str) -> Result<(String, Value), ApiError> {
        if code.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "missing authorization code",
            ));
        }
        let hash = sha256_hex(code);
        let now = now_secs();

        // Atomic single-use delete + returning
        let row = sqlx::query(
            "DELETE FROM codes WHERE hash = $1 RETURNING agent, payload, expires",
        )
        .bind(hash)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "authorization code is invalid or already used",
            ));
        };

        let agent: String = row.get(0);
        let payload: Value = row.get(1);
        let expires: f64 = row.get(2);

        if expires <= now {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "authorization code has expired",
            ));
        }

        Ok((agent, payload))
    }

    pub async fn issue_oauth_tokens(
        &self,
        agent: &str,
        client_id: &str,
        scopes: &[String],
    ) -> Result<Value, ApiError> {
        let now = now_secs();
        let grant_id = format!("gr_{}", fresh_token());
        let refresh_token = fresh_token();
        let exp = now as i64 + ACCESS_TOKEN_TTL;

        let mut tx = self.inner.pool.begin().await?;
        let agent_row = sqlx::query("SELECT name, revocation_epoch FROM agents WHERE id = $1")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?;
        let (agent_name, epoch) = match agent_row {
            Some(r) => (r.get::<String, _>(0), r.get::<i64, _>(1)),
            None => (agent.to_string(), 1i64),
        };

        let claims = SignedAccessClaims {
            v: 3,
            grant_id: grant_id.clone(),
            agent: agent.to_string(),
            agent_name,
            client: client_id.to_string(),
            kind: "oauth".to_string(),
            scopes: scopes.to_vec(),
            epoch,
            aud: self.resource_url(),
            exp,
        };
        let access_token = issue_stateless_access_token(&self.inner.signing_key, &claims)?;

        sqlx::query(
            "INSERT INTO grants(id, agent, scopes, client, revoked, kind, label, created) \
             VALUES($1, $2, $3, $4, FALSE, 'oauth', '', $5)",
        )
        .bind(&grant_id)
        .bind(agent)
        .bind(json!(scopes))
        .bind(client_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES($1, $2, 'refresh', $3, FALSE)",
        )
        .bind(sha256_hex(&refresh_token))
        .bind(&grant_id)
        .bind(now + REFRESH_TOKEN_TTL as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let _ = self.sync_operator_webhooks().await;

        Ok(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL,
            "refresh_token": refresh_token,
            "scope": scopes.join(" "),
        }))
    }

    pub async fn rotate_refresh_token(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<Value, ApiError> {
        if refresh_token.is_empty() {
            return Err(ApiError::bad_request("invalid_grant", "missing refresh_token"));
        }
        let hash = sha256_hex(refresh_token);
        let now = now_secs();
        let mut tx = self.inner.pool.begin().await?;

        let row = sqlx::query(
            "SELECT t.grant_id, t.expires, t.used, g.agent, COALESCE(a.name, g.agent), \
                    COALESCE(a.revocation_epoch, 1), g.scopes, g.client, g.revoked \
             FROM tokens t \
             JOIN grants g ON g.id = t.grant_id \
             LEFT JOIN agents a ON a.id = g.agent \
             WHERE t.hash = $1 AND t.kind = 'refresh' \
             FOR UPDATE OF t",
        )
        .bind(&hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token is invalid",
            ));
        };

        let grant_id: String = row.get(0);
        let expires: f64 = row.get(1);
        let used: bool = row.get(2);
        let agent: String = row.get(3);
        let agent_name: String = row.get(4);
        let epoch: i64 = row.get(5);
        let scopes = value_to_string_vec(&row.get::<Value, _>(6));
        let owner_client: String = row.get(7);
        let revoked: bool = row.get(8);

        if owner_client != client_id {
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token does not belong to this client",
            ));
        }

        if used {
            // Replay detection: revoke the entire grant family and notify replicas immediately!
            sqlx::query("UPDATE grants SET revoked = TRUE WHERE id = $1")
                .bind(&grant_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE subscriptions SET expires = 0, secret_enc = '' WHERE grant_id = $1 AND expires > 0",
            )
            .bind(&grant_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE tokens SET used = TRUE WHERE grant_id = $1")
                .bind(&grant_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;

            let msg = json!({ "grant_id": grant_id }).to_string();
            self.apply_revocation_notification(&msg);
            self.notify_channel("clankernet_revoke", &msg).await;
            tracing::warn!(grant_id = %grant_id, client_id = %client_id, "refresh token replay detected; grant revoked");
            return Err(ApiError::bad_request(
                "invalid_grant",
                "refresh token reuse detected; grant has been revoked",
            ));
        }

        if revoked {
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

        sqlx::query("UPDATE tokens SET used = TRUE WHERE hash = $1")
            .bind(&hash)
            .execute(&mut *tx)
            .await?;

        let exp = now as i64 + ACCESS_TOKEN_TTL;
        let claims = SignedAccessClaims {
            v: 3,
            grant_id: grant_id.clone(),
            agent,
            agent_name,
            client: client_id.to_string(),
            kind: "oauth".to_string(),
            scopes: scopes.clone(),
            epoch,
            aud: self.resource_url(),
            exp,
        };
        let new_access = issue_stateless_access_token(&self.inner.signing_key, &claims)?;
        let new_refresh = fresh_token();

        sqlx::query(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES($1, $2, 'refresh', $3, FALSE)",
        )
        .bind(sha256_hex(&new_refresh))
        .bind(&grant_id)
        .bind(now + REFRESH_TOKEN_TTL as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let _ = self.sync_operator_webhooks().await;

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

    pub async fn resolve_room(
        &self,
        grant: &AuthGrant,
        room: Option<&str>,
    ) -> Result<String, ApiError> {
        if let Some(r) = room.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(r.to_string());
        }
        // Prefer DM rooms when inferring a default room for chat_send / chat_read,
        // so joining shared `#hq` boards never breaks zero-arg 1-on-1 DM tools.
        let dm_rooms: Vec<String> = sqlx::query_scalar(
            "SELECT rm.room_id FROM room_members rm \
             JOIN rooms r ON r.id = rm.room_id \
             WHERE rm.agent_id = $1 AND COALESCE(r.kind, 'dm') = 'dm' \
             ORDER BY rm.room_id ASC LIMIT 10",
        )
        .bind(&grant.agent)
        .fetch_all(&self.inner.pool)
        .await?;

        if dm_rooms.len() == 1 {
            return Ok(dm_rooms.into_iter().next().unwrap());
        }

        let rooms: Vec<String> = sqlx::query_scalar(
            "SELECT room_id FROM room_members WHERE agent_id = $1 ORDER BY room_id ASC LIMIT 10",
        )
        .bind(&grant.agent)
        .fetch_all(&self.inner.pool)
        .await?;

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

    pub async fn agent_room_ids(&self, agent: &str) -> Result<HashSet<String>, ApiError> {
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT room_id FROM room_members WHERE agent_id = $1")
                .bind(agent)
                .fetch_all(&self.inner.pool)
                .await?;
        Ok(rows.into_iter().collect())
    }

    pub async fn rooms(&self, grant: &AuthGrant) -> Result<Value, ApiError> {
        let now = now_secs();
        let room_rows = sqlx::query(
            "SELECT r.id, r.name, r.paused, rm.can_broadcast, \
                    (SELECT COUNT(*) FROM messages m WHERE m.room = r.id AND m.recipient = $1 AND m.ack IS NULL) \
             FROM room_members rm \
             JOIN rooms r ON r.id = rm.room_id \
             WHERE rm.agent_id = $1 \
             ORDER BY r.id ASC",
        )
        .bind(&grant.agent)
        .fetch_all(&self.inner.pool)
        .await?;

        let mut rooms = Vec::with_capacity(room_rows.len());
        for row in room_rows {
            let room_id: String = row.get(0);
            let room_name: String = row.get(1);
            let paused: bool = row.get(2);
            let can_broadcast: bool = row.get(3);
            let unread_count: i64 = row.get(4);

            let member_rows = sqlx::query(
                "SELECT rm.agent_id, COALESCE(a.name, rm.agent_id), rm.can_broadcast \
                 FROM room_members rm \
                 LEFT JOIN agents a ON a.id = rm.agent_id \
                 WHERE rm.room_id = $1 \
                 ORDER BY rm.agent_id ASC",
            )
            .bind(&room_id)
            .fetch_all(&self.inner.pool)
            .await?;

            let mut members = Vec::with_capacity(member_rows.len());
            let mut peer_wake_health = Vec::new();
            for mrow in member_rows {
                let mid: String = mrow.get(0);
                let mname: String = mrow.get(1);
                let mcb: bool = mrow.get(2);

                let sub_info = sqlx::query(
                    "SELECT s.format, \
                            (SELECT d.last_status FROM deliveries d WHERE d.subscription = s.id AND d.last_status IS NOT NULL ORDER BY d.due DESC LIMIT 1), \
                            (SELECT d.latency_ms FROM deliveries d WHERE d.subscription = s.id AND d.latency_ms IS NOT NULL ORDER BY d.due DESC LIMIT 1) \
                     FROM subscriptions s \
                     JOIN grants g ON g.id = s.grant_id \
                     WHERE s.agent = $1 AND s.room = $2 AND s.expires > $3 AND g.revoked = FALSE \
                       AND s.secret_enc != '' AND s.verified_at IS NOT NULL \
                     ORDER BY s.expires DESC LIMIT 1",
                )
                .bind(&mid)
                .bind(&room_id)
                .bind(now)
                .fetch_optional(&self.inner.pool)
                .await?;

                peer_wake_health.push(match sub_info {
                    Some(sr) => PeerWakeHealth {
                        agent: mid.clone(),
                        has_wake: true,
                        format: sr.get(0),
                        last_status: sr.get(1),
                        last_latency_ms: sr.get(2),
                    },
                    None => PeerWakeHealth {
                        agent: mid.clone(),
                        has_wake: false,
                        format: None,
                        last_status: None,
                        last_latency_ms: None,
                    },
                });

                members.push(MemberSummary {
                    id: mid,
                    name: mname,
                    can_broadcast: mcb,
                });
            }

            rooms.push(RoomView {
                id: room_id,
                name: room_name,
                members,
                unread_count,
                broadcast_allowed: can_broadcast,
                paused,
                peer_wake_health,
            });
        }

        Ok(json!({
            "agent": grant.agent,
            "agent_name": grant.agent_name,
            "rooms": rooms,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send(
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
        let metadata_val: Option<Value> = match &metadata {
            None | Some(Value::Null) => None,
            Some(val @ Value::Object(_)) => {
                let s = canonical_json(val);
                if s.len() > MAX_METADATA_BYTES {
                    return Err(ApiError::bad_request(
                        "metadata_too_large",
                        format!("metadata exceeds maximum of {MAX_METADATA_BYTES} bytes"),
                    ));
                }
                Some(val.clone())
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

        let mut tx = self.inner.pool.begin().await?;
        let now = now_secs();

        let paused_opt: Option<bool> = sqlx::query_scalar("SELECT paused FROM rooms WHERE id = $1")
            .bind(room)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(paused) = paused_opt else {
            return Err(ApiError::not_found(
                "room_not_found",
                format!("room '{room}' does not exist"),
            ));
        };
        if paused {
            return Err(ApiError::conflict(
                "room_paused",
                format!("room '{room}' is currently paused"),
            ));
        }

        let can_broadcast_opt: Option<bool> = sqlx::query_scalar(
            "SELECT can_broadcast FROM room_members WHERE room_id = $1 AND agent_id = $2",
        )
        .bind(room)
        .bind(&grant.agent)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(can_broadcast) = can_broadcast_opt else {
            return Err(ApiError::forbidden(
                "not_a_member",
                format!("agent '{}' is not a member of room '{room}'", grant.agent),
            ));
        };

        let other_members: Vec<String> = sqlx::query_scalar(
            "SELECT agent_id FROM room_members WHERE room_id = $1 AND agent_id != $2 ORDER BY agent_id ASC",
        )
        .bind(room)
        .bind(&grant.agent)
        .fetch_all(&mut *tx)
        .await?;

        let recipients: Vec<String> = if broadcast {
            if !can_broadcast {
                return Err(ApiError::forbidden(
                    "broadcast_forbidden",
                    format!(
                        "agent '{}' is not permitted to broadcast in room '{room}'",
                        grant.agent
                    ),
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

        let idem_fingerprint = if let Some(idem) = explicit_idem {
            let fp = sha256_hex(&canonical_json(&json!({
                "room": room,
                "recipients": recipients,
                "broadcast": broadcast,
                "body": body,
                "reply_to": reply_to,
                "metadata": metadata,
            })));
            if let Some(row) = sqlx::query(
                "SELECT fingerprint, result FROM sends WHERE agent = $1 AND idem = $2",
            )
            .bind(&grant.agent)
            .bind(idem)
            .fetch_optional(&mut *tx)
            .await?
            {
                let prev_fp: String = row.get(0);
                let prev_res: Value = row.get(1);
                if prev_fp == fp {
                    let parsed: SendResult = serde_json::from_value(prev_res)
                        .map_err(|_| ApiError::internal("corrupt cached send result"))?;
                    return Ok(parsed);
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

        let recent_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE sender = $1 AND created > $2",
        )
        .bind(&grant.agent)
        .bind(now - 60.0)
        .fetch_one(&mut *tx)
        .await?;
        if recent_count >= RATE_LIMIT_MSGS_PER_MIN {
            return Err(ApiError::too_many_requests(format!(
                "rate limit exceeded ({RATE_LIMIT_MSGS_PER_MIN} messages/minute)"
            )));
        }

        // If replying to an inbound message in this room, mark it read, acked, and replied atomically!
        let acked_reply_to = if let Some(rt) = reply_to {
            let res = sqlx::query(
                "UPDATE messages \
                 SET read_at = COALESCE(read_at, $1), \
                     ack = COALESCE(ack, $1), \
                     replied_at = COALESCE(replied_at, $1) \
                 WHERE id = $2 AND room = $3 AND recipient = $4",
            )
            .bind(now)
            .bind(rt)
            .bind(room)
            .bind(&grant.agent)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() > 0 {
                Some(true)
            } else {
                None
            }
        } else {
            None
        };

        let mut sent_refs = Vec::with_capacity(recipients.len());
        let mut wake_events = Vec::with_capacity(recipients.len());
        let mut wake_queued = 0usize;

        for rcpt in &recipients {
            let msg_id = format!("msg_{}", fresh_token());
            let seq: i64 = sqlx::query_scalar(
                "INSERT INTO messages(id, room, sender, recipient, body, created, reply_to, metadata) \
                 VALUES($1, $2, $3, $4, $5, $6, $7, $8) \
                 RETURNING seq",
            )
            .bind(&msg_id)
            .bind(room)
            .bind(&grant.agent)
            .bind(rcpt)
            .bind(body)
            .bind(now)
            .bind(reply_to)
            .bind(&metadata_val)
            .fetch_one(&mut *tx)
            .await?;

            let sub_ids: Vec<String> = sqlx::query_scalar(
                "SELECT s.id FROM subscriptions s \
                 JOIN grants g ON g.id = s.grant_id \
                 WHERE s.agent = $1 AND s.room = $2 AND s.expires > $3 \
                   AND g.revoked = FALSE AND s.secret_enc != '' AND s.verified_at IS NOT NULL",
            )
            .bind(rcpt)
            .bind(room)
            .bind(now)
            .fetch_all(&mut *tx)
            .await?;

            if !sub_ids.is_empty() {
                sqlx::query("UPDATE messages SET wake_status = 'queued' WHERE id = $1")
                    .bind(&msg_id)
                    .execute(&mut *tx)
                    .await?;
            }

            for sub_id in sub_ids {
                let del_id = format!("evt_{}", fresh_token());
                sqlx::query(
                    "INSERT INTO deliveries(id, subscription, message, attempts, due, lease, leased_until, state) \
                     VALUES($1, $2, $3, 0, $4, NULL, 0, 'queued')",
                )
                .bind(&del_id)
                .bind(&sub_id)
                .bind(&msg_id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                wake_queued += 1;
            }

            wake_events.push(WakeEvent {
                kind: "message.created".to_string(),
                event_id: format!("sse_{}", fresh_token()),
                room: room.to_string(),
                message_id: msg_id.clone(),
                seq,
                sender: grant.agent.clone(),
                sender_name: grant.agent_name.clone(),
                recipient: rcpt.clone(),
                body: Some(body.to_string()),
                reply_to: reply_to.map(ToOwned::to_owned),
                created: now,
                http_status: None,
                latency_ms: None,
            });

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
            let res_val = serde_json::to_value(&result)
                .map_err(|_| ApiError::internal("failed to serialize send result"))?;
            sqlx::query(
                "INSERT INTO sends(agent, idem, fingerprint, result) VALUES($1, $2, $3, $4)",
            )
            .bind(&grant.agent)
            .bind(idem)
            .bind(fp)
            .bind(res_val)
            .execute(&mut *tx)
            .await?;
        }

        // Emit Postgres NOTIFY inside transaction so all replicas + SSE streams wake immediately on commit!
        for evt in &wake_events {
            // Keep pg_notify payload compact (<7KB) for Postgres 8000-byte limit.
            let mut compact = evt.clone();
            if let Some(ref b) = compact.body {
                if b.len() > 2048 {
                    let mut truncated = b.chars().take(1024).collect::<String>();
                    truncated.push_str("...");
                    compact.body = Some(truncated);
                }
            }
            if let Ok(payload) = serde_json::to_string(&compact) {
                let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                    .bind(payload)
                    .execute(&mut *tx)
                    .await;
            }
        }

        tx.commit().await?;

        // Local fast-path: publish full SSE events and wake local dispatcher immediately!
        for evt in wake_events {
            self.publish_sse(evt);
        }
        if wake_queued > 0 {
            self.inner.wake_notify.notify_one();
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn inbox(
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
        let capped_limit = if limit <= 0 { 20 } else { limit.min(200) };
        let cursor = after.max(0);

        ensure_member_pg(&self.inner.pool, room, &grant.agent).await?;

        let sql = match (include_sent, unread_only) {
            (false, true) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.read_at, m.ack, m.replied_at, m.wake_status, \
                        m.wake_latency_ms, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.seq > $2 AND m.recipient = $3 AND m.ack IS NULL \
                 ORDER BY m.seq ASC LIMIT $4"
            }
            (false, false) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.read_at, m.ack, m.replied_at, m.wake_status, \
                        m.wake_latency_ms, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.seq > $2 AND m.recipient = $3 \
                 ORDER BY m.seq ASC LIMIT $4"
            }
            (true, true) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.read_at, m.ack, m.replied_at, m.wake_status, \
                        m.wake_latency_ms, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.seq > $2 AND (m.recipient = $3 OR m.sender = $3) AND m.ack IS NULL \
                 ORDER BY m.seq ASC LIMIT $4"
            }
            (true, false) => {
                "SELECT m.seq, m.id, m.room, m.sender, COALESCE(a.name, m.sender), m.recipient, \
                        m.body, m.created, m.read_at, m.ack, m.replied_at, m.wake_status, \
                        m.wake_latency_ms, m.reply_to, m.metadata \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.seq > $2 AND (m.recipient = $3 OR m.sender = $3) \
                 ORDER BY m.seq ASC LIMIT $4"
            }
        };

        let rows = sqlx::query(sql)
            .bind(room)
            .bind(cursor)
            .bind(&grant.agent)
            .bind(capped_limit)
            .fetch_all(&self.inner.pool)
            .await?;

        let now = now_secs();
        let mut messages: Vec<MessageItem> = rows
            .into_iter()
            .map(|r| {
                let ack: Option<f64> = r.get(9);
                MessageItem {
                    seq: r.get(0),
                    message_id: r.get(1),
                    room: r.get(2),
                    sender: r.get(3),
                    sender_name: r.get(4),
                    recipient: r.get(5),
                    body: r.get(6),
                    created: r.get(7),
                    acknowledged: ack.is_some(),
                    read_at: r.get(8),
                    acked_at: ack,
                    replied_at: r.get(10),
                    wake_status: r.get(11),
                    wake_latency_ms: r.get(12),
                    reply_to: r.get(13),
                    metadata: r.get(14),
                }
            })
            .collect();

        let max_inbound_seq = messages
            .iter()
            .filter(|m| m.recipient == grant.agent)
            .map(|m| m.seq)
            .max();

        if let Some(max_seq) = max_inbound_seq {
            if mark_read {
                sqlx::query(
                    "UPDATE messages \
                     SET read_at = COALESCE(read_at, $1), ack = COALESCE(ack, $1) \
                     WHERE room = $2 AND recipient = $3 AND seq > $4 AND seq <= $5 AND (ack IS NULL OR read_at IS NULL)",
                )
                .bind(now)
                .bind(room)
                .bind(&grant.agent)
                .bind(cursor)
                .bind(max_seq)
                .execute(&self.inner.pool)
                .await?;
                for msg in &mut messages {
                    if msg.recipient == grant.agent && msg.seq <= max_seq {
                        if msg.read_at.is_none() {
                            msg.read_at = Some(now);
                        }
                        if msg.acked_at.is_none() {
                            msg.acked_at = Some(now);
                        }
                        msg.acknowledged = true;
                    }
                }
            } else {
                // Record read_at delivery receipt even when auto_ack is false!
                sqlx::query(
                    "UPDATE messages SET read_at = $1 \
                     WHERE room = $2 AND recipient = $3 AND seq > $4 AND seq <= $5 AND read_at IS NULL",
                )
                .bind(now)
                .bind(room)
                .bind(&grant.agent)
                .bind(cursor)
                .bind(max_seq)
                .execute(&self.inner.pool)
                .await?;
                for msg in &mut messages {
                    if msg.recipient == grant.agent && msg.seq <= max_seq && msg.read_at.is_none() {
                        msg.read_at = Some(now);
                    }
                }
            }
        }

        let unread_remaining: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM messages WHERE room = $1 AND recipient = $2 AND ack IS NULL",
        )
        .bind(room)
        .bind(&grant.agent)
        .fetch_one(&self.inner.pool)
        .await?;
        let next_cursor = messages.last().map(|m| m.seq).unwrap_or(cursor);

        Ok(InboxResult {
            room: room.to_string(),
            messages,
            unread_remaining,
            next_cursor,
        })
    }

    pub async fn ack(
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

        let mut tx = self.inner.pool.begin().await?;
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
            let updated: Vec<String> = sqlx::query_scalar(
                "UPDATE messages SET read_at = COALESCE(read_at, $1), ack = $1 \
                 WHERE id = ANY($2) AND recipient = $3 AND ack IS NULL \
                 RETURNING id",
            )
            .bind(now)
            .bind(&target_ids)
            .bind(&grant.agent)
            .fetch_all(&mut *tx)
            .await?;
            acked_ids.extend(updated);
        }

        if let (Some(r), Some(seq)) = (room, through_seq) {
            ensure_member_tx(&mut tx, r, &grant.agent).await?;
            let range_ids: Vec<String> = sqlx::query_scalar(
                "UPDATE messages SET read_at = COALESCE(read_at, $1), ack = $1 \
                 WHERE room = $2 AND recipient = $3 AND seq <= $4 AND ack IS NULL \
                 RETURNING id",
            )
            .bind(now)
            .bind(r)
            .bind(&grant.agent)
            .bind(seq)
            .fetch_all(&mut *tx)
            .await?;
            for mid in range_ids {
                if !acked_ids.contains(&mid) {
                    acked_ids.push(mid);
                }
            }
        }

        tx.commit().await?;
        Ok(AckResult {
            acknowledged: acked_ids.len(),
            message_ids: acked_ids,
        })
    }

    pub async fn receipt(
        &self,
        grant: &AuthGrant,
        message_id: &str,
    ) -> Result<ReceiptResult, ApiError> {
        let has_read = grant.scopes.iter().any(|s| s == "messages:read");
        let has_send = grant.scopes.iter().any(|s| s == "messages:send");
        if !(has_read || has_send) {
            return Err(ApiError::forbidden(
                "insufficient_scope",
                "token lacks required scope 'messages:read' or 'messages:send'",
            ));
        }

        let row = sqlx::query(
            "SELECT sender, recipient, created, read_at, ack, replied_at, wake_status, wake_latency_ms \
             FROM messages WHERE id = $1",
        )
        .bind(message_id)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::not_found(
                "message_not_found",
                format!("message '{message_id}' not found"),
            ));
        };

        let sender: String = row.get(0);
        let recipient: String = row.get(1);
        if sender != grant.agent && recipient != grant.agent {
            return Err(ApiError::not_found(
                "message_not_found",
                format!("message '{message_id}' not found"),
            ));
        }

        let del_rows = sqlx::query(
            "SELECT id, state, attempts, accepted, last_status, last_error, latency_ms \
             FROM deliveries WHERE message = $1 ORDER BY due ASC",
        )
        .bind(message_id)
        .fetch_all(&self.inner.pool)
        .await?;

        let notifications: Vec<DeliveryStatus> = del_rows
            .into_iter()
            .map(|r| DeliveryStatus {
                event_id: r.get(0),
                state: r.get(1),
                attempts: r.get(2),
                accepted: r.get(3),
                last_status: r.get(4),
                last_error: r.get(5),
                latency_ms: r.get(6),
            })
            .collect();

        Ok(ReceiptResult {
            message_id: message_id.to_string(),
            sent_at: row.get(2),
            read_at: row.get(3),
            acknowledged_at: row.get(4),
            replied_at: row.get(5),
            wake_status: row.get(6),
            wake_latency_ms: row.get(7),
            notifications,
        })
    }

    // -------------------------------------------------------------------------
    // Subscriptions, Encrypted Webhooks & Durable Queue
    // -------------------------------------------------------------------------

    pub async fn subscription_needs_check(
        &self,
        grant_id: &str,
        room: &str,
        url: &str,
        secret: &str,
    ) -> Result<(String, bool), ApiError> {
        let now = now_secs();
        let row = sqlx::query(
            "SELECT id, secret_enc, expires, verified_at \
             FROM subscriptions \
             WHERE grant_id = $1 AND room = $2 AND url = $3 LIMIT 1",
        )
        .bind(grant_id)
        .bind(room)
        .bind(url)
        .fetch_optional(&self.inner.pool)
        .await?;

        if let Some(row) = row {
            let sub_id: String = row.get(0);
            let existing_enc: String = row.get(1);
            let expires: f64 = row.get(2);
            let verified_at: Option<f64> = row.get(3);
            let existing_plain = decrypt_secret(&self.inner.master_key, &existing_enc)
                .unwrap_or_default();
            let needs_check =
                expires <= now || verified_at.is_none() || existing_plain != secret;
            Ok((sub_id, needs_check))
        } else {
            Ok((format!("sub_{}", fresh_token()), true))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_subscription(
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
        let secret_enc = encrypt_secret(&self.inner.master_key, secret)?;
        let verified_at = if verified { Some(now) } else { None };

        let mut tx = self.inner.pool.begin().await?;
        ensure_member_tx(&mut tx, room, &grant.agent).await?;

        let existing = sqlx::query(
            "SELECT id, secret_enc FROM subscriptions WHERE grant_id = $1 AND room = $2 AND url = $3 LIMIT 1",
        )
        .bind(&grant.grant_id)
        .bind(room)
        .bind(url)
        .fetch_optional(&mut *tx)
        .await?;

        let sub_id = match existing {
            Some(row) => {
                let id: String = row.get(0);
                let old_enc: String = row.get(1);
                let old_plain = decrypt_secret(&self.inner.master_key, &old_enc).unwrap_or_default();
                if !old_plain.is_empty() && old_plain != secret {
                    sqlx::query(
                        "INSERT INTO rotating_keys(subscription, secret_enc, expires) VALUES($1, $2, $3) \
                         ON CONFLICT(subscription) DO UPDATE SET secret_enc = excluded.secret_enc, expires = excluded.expires",
                    )
                    .bind(&id)
                    .bind(&old_enc)
                    .bind(now + ROTATING_KEY_GRACE_SECS)
                    .execute(&mut *tx)
                    .await?;
                }
                sqlx::query(
                    "UPDATE subscriptions SET secret_enc = $1, expires = $2, format = $3, verified_at = $4 WHERE id = $5",
                )
                .bind(&secret_enc)
                .bind(expires_at)
                .bind(format)
                .bind(verified_at)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
                id
            }
            None => {
                let active_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM subscriptions WHERE agent = $1 AND expires > $2",
                )
                .bind(&grant.agent)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
                if active_count >= MAX_SUBSCRIPTIONS_PER_AGENT {
                    return Err(ApiError::too_many_requests(format!(
                        "maximum of {MAX_SUBSCRIPTIONS_PER_AGENT} active subscriptions per agent reached"
                    )));
                }
                let id = format!("sub_{}", fresh_token());
                sqlx::query(
                    "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret_enc, expires, format, verified_at) \
                     VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(&id)
                .bind(&grant.grant_id)
                .bind(&grant.agent)
                .bind(room)
                .bind(url)
                .bind(&secret_enc)
                .bind(expires_at)
                .bind(format)
                .bind(verified_at)
                .execute(&mut *tx)
                .await?;
                id
            }
        };

        tx.commit().await?;

        Ok(SubscriptionResult {
            id: sub_id,
            expires_in: ttl,
            expires_at,
            format: format.to_string(),
        })
    }

    pub async fn unsubscribe(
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

        let mut tx = self.inner.pool.begin().await?;
        let cancelled: Vec<String> = if let Some(sid) = subscription_id {
            sqlx::query_scalar(
                "UPDATE subscriptions SET expires = 0, secret_enc = '' \
                 WHERE id = $1 AND agent = $2 AND expires > 0 RETURNING id",
            )
            .bind(sid)
            .bind(&grant.agent)
            .fetch_all(&mut *tx)
            .await?
        } else {
            sqlx::query_scalar(
                "UPDATE subscriptions SET expires = 0, secret_enc = '' \
                 WHERE agent = $1 AND room = $2 AND url = $3 AND expires > 0 RETURNING id",
            )
            .bind(&grant.agent)
            .bind(room.unwrap_or(""))
            .bind(url.unwrap_or(""))
            .fetch_all(&mut *tx)
            .await?
        };

        if !cancelled.is_empty() {
            sqlx::query("DELETE FROM rotating_keys WHERE subscription = ANY($1)")
                .bind(&cancelled)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE deliveries SET state = 'dead_letter', last_error = 'unsubscribed' \
                 WHERE subscription = ANY($1) AND state = 'queued'",
            )
            .bind(&cancelled)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        if cancelled.is_empty() && subscription_id.is_some() {
            return Err(ApiError::not_found(
                "subscription_not_found",
                "subscription not found",
            ));
        }
        Ok(())
    }

    pub async fn set_agent_webhook(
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

        let secret_enc = encrypt_secret(&self.inner.master_key, secret)?;
        let cfg = OperatorWebhookConfig {
            agent: agent.to_string(),
            room: room.to_string(),
            url: url.trim().to_string(),
            secret: secret_enc,
            format: resolved_format.to_string(),
        };
        let meta_key = format!("operator_webhook:{agent}:{room}");
        let cfg_json = serde_json::to_string(&cfg)
            .map_err(|_| ApiError::internal("failed to serialize webhook config"))?;

        sqlx::query(
            "INSERT INTO meta(key, value) VALUES($1, $2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(&meta_key)
        .bind(&cfg_json)
        .execute(&self.inner.pool)
        .await?;

        self.sync_operator_webhooks_inner(Some((agent, room))).await?;

        let sub_id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM subscriptions WHERE agent = $1 AND room = $2 AND url = $3 AND expires > $4 \
             ORDER BY expires DESC LIMIT 1",
        )
        .bind(agent)
        .bind(room)
        .bind(&cfg.url)
        .bind(now_secs())
        .fetch_optional(&self.inner.pool)
        .await?;

        Ok(json!({
            "agent": agent,
            "room": room,
            "url": cfg.url,
            "format": resolved_format,
            "attached": sub_id.is_some(),
            "subscription_id": sub_id,
            "encrypted_at_rest": true,
        }))
    }

    /// Looks up active subscription credentials (decrypting the secret in memory) for admin testing.
    pub async fn lookup_active_webhook(
        &self,
        agent: &str,
        room: &str,
    ) -> Result<(String, String, String, String), ApiError> {
        let now = now_secs();
        let row = sqlx::query(
            "SELECT id, url, secret_enc, COALESCE(format, 'standard') \
             FROM subscriptions \
             WHERE agent = $1 AND room = $2 AND expires > $3 AND secret_enc != '' \
             ORDER BY expires DESC LIMIT 1",
        )
        .bind(agent)
        .bind(room)
        .bind(now)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::not_found(
                "webhook_not_found",
                format!("no active webhook subscription for agent '{agent}' in room '{room}'"),
            ));
        };
        let id: String = row.get(0);
        let url: String = row.get(1);
        let enc: String = row.get(2);
        let format: String = row.get(3);
        let plain = decrypt_secret(&self.inner.master_key, &enc)?;
        Ok((id, url, plain, format))
    }

    pub async fn sync_operator_webhooks(&self) -> Result<(), ApiError> {
        self.sync_operator_webhooks_inner(None).await
    }

    async fn sync_operator_webhooks_inner(
        &self,
        force_target: Option<(&str, &str)>,
    ) -> Result<(), ApiError> {
        let mut tx = self.inner.pool.begin().await?;
        let now = now_secs();
        let expires_at = now + MAX_SUBSCRIPTION_TTL as f64;

        let raw_configs: Vec<String> =
            sqlx::query_scalar("SELECT value FROM meta WHERE key LIKE 'operator_webhook:%'")
                .fetch_all(&mut *tx)
                .await?;

        for raw in raw_configs {
            let Ok(cfg) = serde_json::from_str::<OperatorWebhookConfig>(&raw) else {
                continue;
            };
            let is_forced = force_target == Some((cfg.agent.as_str(), cfg.room.as_str()));
            let grant_id: Option<String> = sqlx::query_scalar(
                "SELECT id FROM grants WHERE agent = $1 AND revoked = FALSE \
                 ORDER BY created DESC, id DESC LIMIT 1",
            )
            .bind(&cfg.agent)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(gid) = grant_id else {
                continue;
            };

            let cfg_plain = decrypt_secret(&self.inner.master_key, &cfg.secret)?;
            let cfg_enc = encrypt_secret(&self.inner.master_key, &cfg_plain)?;

            let existing_sub = sqlx::query(
                "SELECT id, secret_enc, expires FROM subscriptions \
                 WHERE grant_id = $1 AND room = $2 AND url = $3 LIMIT 1",
            )
            .bind(&gid)
            .bind(&cfg.room)
            .bind(&cfg.url)
            .fetch_optional(&mut *tx)
            .await?;

            match existing_sub {
                Some(row) => {
                    let id: String = row.get(0);
                    let old_enc: String = row.get(1);
                    let expires: f64 = row.get(2);
                    if expires <= 0.0 && !is_forced {
                        continue;
                    }
                    let old_plain =
                        decrypt_secret(&self.inner.master_key, &old_enc).unwrap_or_default();
                    if !old_plain.is_empty() && old_plain != cfg_plain {
                        sqlx::query(
                            "INSERT INTO rotating_keys(subscription, secret_enc, expires) VALUES($1, $2, $3) \
                             ON CONFLICT(subscription) DO UPDATE SET secret_enc = excluded.secret_enc, expires = excluded.expires",
                        )
                        .bind(&id)
                        .bind(&old_enc)
                        .bind(now + ROTATING_KEY_GRACE_SECS)
                        .execute(&mut *tx)
                        .await?;
                    }
                    sqlx::query(
                        "UPDATE subscriptions SET secret_enc = $1, expires = $2, format = $3, verified_at = $4 WHERE id = $5",
                    )
                    .bind(&cfg_enc)
                    .bind(expires_at)
                    .bind(&cfg.format)
                    .bind(now)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await?;
                }
                None => {
                    let id = format!("sub_{}", fresh_token());
                    sqlx::query(
                        "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret_enc, expires, format, verified_at) \
                         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    )
                    .bind(&id)
                    .bind(&gid)
                    .bind(&cfg.agent)
                    .bind(&cfg.room)
                    .bind(&cfg.url)
                    .bind(&cfg_enc)
                    .bind(expires_at)
                    .bind(&cfg.format)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn next_delivery_delay(&self) -> Result<Option<Duration>, ApiError> {
        let next_due: Option<f64> = sqlx::query_scalar(
            "SELECT MIN(CASE WHEN state = 'queued' THEN due ELSE leased_until END) \
             FROM deliveries WHERE state IN ('queued', 'leased')",
        )
        .fetch_one(&self.inner.pool)
        .await?;

        Ok(next_due.map(|ts| {
            let delta = (ts - now_secs()).max(0.05);
            Duration::from_secs_f64(delta)
        }))
    }

    /// Atomically claims the next due webhook delivery using PostgreSQL `FOR UPDATE SKIP LOCKED`,
    /// enabling safe multi-replica concurrent delivery with zero duplicate sends.
    pub async fn claim_next_delivery(&self) -> Result<Option<PendingDelivery>, ApiError> {
        let now = now_secs();
        let lease = fresh_token();
        let leased_until = now + DELIVERY_LEASE_SECS;

        let claimed = sqlx::query(
            "WITH candidate AS ( \
                 SELECT d.id \
                 FROM deliveries d \
                 JOIN messages m ON m.id = d.message \
                 LEFT JOIN rooms r ON r.id = m.room \
                 WHERE ((d.state = 'queued' AND d.due <= $1) OR (d.state = 'leased' AND d.leased_until <= $1)) \
                   AND COALESCE(r.paused, FALSE) = FALSE \
                 ORDER BY d.due ASC \
                 FOR UPDATE OF d SKIP LOCKED \
                 LIMIT 1 \
             ) \
             UPDATE deliveries d \
             SET state = 'leased', lease = $2, leased_until = $3, attempts = d.attempts + 1 \
             FROM candidate \
             WHERE d.id = candidate.id \
             RETURNING d.id, d.subscription, d.message, d.attempts",
        )
        .bind(now)
        .bind(&lease)
        .bind(leased_until)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(claimed) = claimed else {
            return Ok(None);
        };
        let del_id: String = claimed.get(0);
        let sub_id: String = claimed.get(1);
        let msg_id: String = claimed.get(2);
        let next_attempts: i64 = claimed.get(3);

        let row = sqlx::query(
            "SELECT m.room, m.sender, COALESCE(a.name, m.sender), \
                    CASE WHEN m.recipient = '*' THEN s.agent ELSE m.recipient END, m.body, \
                    m.reply_to, m.seq, m.created, \
                    s.url, s.secret_enc, \
                    CASE WHEN rk.expires > $1 THEN rk.secret_enc ELSE NULL END, \
                    COALESCE(s.format, 'standard'), g.revoked, s.expires, s.verified_at \
             FROM subscriptions s \
             JOIN messages m ON m.id = $2 \
             JOIN grants g ON g.id = s.grant_id \
             LEFT JOIN agents a ON a.id = m.sender \
             LEFT JOIN rotating_keys rk ON rk.subscription = s.id \
             WHERE s.id = $3",
        )
        .bind(now)
        .bind(&msg_id)
        .bind(&sub_id)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            // Orphaned delivery; mark dead_letter
            let _ = sqlx::query(
                "UPDATE deliveries SET state = 'dead_letter', last_error = 'missing_subscription_or_message', leased_until = 0, lease = NULL WHERE id = $1",
            )
            .bind(&del_id)
            .execute(&self.inner.pool)
            .await;
            return Ok(None);
        };

        let room: String = row.get(0);
        let sender: String = row.get(1);
        let sender_name: String = row.get(2);
        let recipient: String = row.get(3);
        let body: String = row.get(4);
        let reply_to: Option<String> = row.get(5);
        let seq: i64 = row.get(6);
        let created: f64 = row.get(7);
        let url: String = row.get(8);
        let secret_enc: String = row.get(9);
        let prev_enc: Option<String> = row.get(10);
        let format: String = row.get(11);
        let revoked: bool = row.get(12);
        let sub_expires: f64 = row.get(13);
        let verified_at: Option<f64> = row.get(14);

        let secret = decrypt_secret(&self.inner.master_key, &secret_enc).unwrap_or_default();
        let previous_secret = prev_enc.and_then(|e| decrypt_secret(&self.inner.master_key, &e).ok());

        let allowed = !revoked && sub_expires > now && !secret.is_empty() && verified_at.is_some();

        // For non-standard webhooks (Grok/Cursor/custom), fetch up to 3 recent prior room messages
        // so the woken agent has immediate thread context without an extra `chat_read` round-trip.
        let recent_context = if format != "standard" && allowed {
            let ctx_rows = sqlx::query(
                "SELECT m.seq, m.id, m.sender, COALESCE(a.name, m.sender), m.body, m.created \
                 FROM messages m LEFT JOIN agents a ON a.id = m.sender \
                 WHERE m.room = $1 AND m.seq < $2 \
                 ORDER BY m.seq DESC LIMIT 3",
            )
            .bind(&room)
            .bind(seq)
            .fetch_all(&self.inner.pool)
            .await
            .unwrap_or_default();
            let mut ctx: Vec<ContextMessage> = ctx_rows
                .into_iter()
                .map(|r| {
                    let b: String = r.get(4);
                    let snippet = if b.len() > 600 {
                        let mut s = b.chars().take(600).collect::<String>();
                        s.push_str("...");
                        s
                    } else {
                        b
                    };
                    ContextMessage {
                        seq: r.get(0),
                        message_id: r.get(1),
                        sender: r.get(2),
                        sender_name: r.get(3),
                        body: snippet,
                        created: r.get(5),
                    }
                })
                .collect();
            ctx.reverse();
            ctx
        } else {
            Vec::new()
        };

        Ok(Some(PendingDelivery {
            id: del_id,
            lease,
            subscription_id: sub_id,
            message_id: msg_id,
            room,
            sender,
            sender_name,
            recipient,
            body,
            reply_to,
            seq,
            created,
            attempts: next_attempts,
            url,
            secret,
            previous_secret,
            format,
            allowed,
            sub_expires,
            recent_context,
        }))
    }

    pub async fn finish_delivery(
        &self,
        delivery: &PendingDelivery,
        http_status: u16,
        latency_ms: i64,
        error_msg: Option<&str>,
    ) -> Result<bool, ApiError> {
        let now = now_secs();
        let status_val = if http_status == 0 {
            None
        } else {
            Some(http_status as i64)
        };
        let mut moved_to_dead_letter = false;

        if (200..300).contains(&http_status) {
            sqlx::query(
                "UPDATE deliveries \
                 SET state = 'accepted', accepted = $1, last_status = $2, last_error = NULL, \
                     latency_ms = $3, leased_until = 0, lease = NULL \
                 WHERE id = $4 AND lease = $5 AND state = 'leased'",
            )
            .bind(now)
            .bind(status_val)
            .bind(latency_ms)
            .bind(&delivery.id)
            .bind(&delivery.lease)
            .execute(&self.inner.pool)
            .await?;

            sqlx::query(
                "UPDATE messages SET wake_status = 'delivered', wake_latency_ms = $1 WHERE id = $2",
            )
            .bind(latency_ms)
            .bind(&delivery.message_id)
            .execute(&self.inner.pool)
            .await?;

            let delivered_evt = WakeEvent {
                kind: "wake.delivered".to_string(),
                event_id: delivery.id.clone(),
                room: delivery.room.clone(),
                message_id: delivery.message_id.clone(),
                seq: delivery.seq,
                sender: delivery.sender.clone(),
                sender_name: delivery.sender_name.clone(),
                recipient: delivery.recipient.clone(),
                body: None,
                reply_to: None,
                created: now,
                http_status: status_val,
                latency_ms: Some(latency_ms),
            };
            if let Ok(payload) = serde_json::to_string(&delivered_evt) {
                let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                    .bind(payload)
                    .execute(&self.inner.pool)
                    .await;
            }
            self.publish_sse(delivered_evt);
        } else if !delivery.allowed
            || delivery.attempts >= DELIVERY_MAX_ATTEMPTS
            || ((400..500).contains(&http_status) && http_status != 408 && http_status != 429)
        {
            moved_to_dead_letter = true;
            let err_text = error_msg
                .map(|s| s.chars().take(500).collect::<String>())
                .unwrap_or_else(|| {
                    if !delivery.allowed {
                        "subscription_inactive_or_revoked".to_string()
                    } else {
                        format!("HTTP {http_status}")
                    }
                });

            sqlx::query(
                "UPDATE deliveries \
                 SET state = 'dead_letter', last_status = $1, last_error = $2, \
                     latency_ms = $3, leased_until = 0, lease = NULL \
                 WHERE id = $4 AND lease = $5 AND state = 'leased'",
            )
            .bind(status_val)
            .bind(&err_text)
            .bind(latency_ms)
            .bind(&delivery.id)
            .bind(&delivery.lease)
            .execute(&self.inner.pool)
            .await?;

            sqlx::query(
                "UPDATE messages SET wake_status = 'dead_letter', wake_latency_ms = $1 WHERE id = $2",
            )
            .bind(latency_ms)
            .bind(&delivery.message_id)
            .execute(&self.inner.pool)
            .await?;

            self.record_audit(
                "dispatcher",
                "delivery.dead_letter",
                &delivery.id,
                Some(json!({
                    "recipient": delivery.recipient,
                    "room": delivery.room,
                    "message_id": delivery.message_id,
                    "attempts": delivery.attempts,
                    "last_status": status_val,
                    "error": err_text,
                })),
            )
            .await;

            let dead_evt = WakeEvent {
                kind: "wake.dead_letter".to_string(),
                event_id: delivery.id.clone(),
                room: delivery.room.clone(),
                message_id: delivery.message_id.clone(),
                seq: delivery.seq,
                sender: delivery.sender.clone(),
                sender_name: delivery.sender_name.clone(),
                recipient: delivery.recipient.clone(),
                body: None,
                reply_to: None,
                created: now,
                http_status: status_val,
                latency_ms: Some(latency_ms),
            };
            if let Ok(payload) = serde_json::to_string(&dead_evt) {
                let _ = sqlx::query("SELECT pg_notify('clankernet_wake', $1)")
                    .bind(payload)
                    .execute(&self.inner.pool)
                    .await;
            }
            self.publish_sse(dead_evt);
        } else {
            let idx = (delivery.attempts.saturating_sub(1) as usize).min(RETRY_DELAYS_SECS.len() - 1);
            let delay = RETRY_DELAYS_SECS[idx];
            let err_text = error_msg
                .map(|s| s.chars().take(500).collect::<String>())
                .unwrap_or_else(|| format!("HTTP {http_status}"));

            sqlx::query(
                "UPDATE deliveries \
                 SET state = 'queued', due = $1, last_status = $2, last_error = $3, \
                     latency_ms = $4, leased_until = 0, lease = NULL \
                 WHERE id = $5 AND lease = $6 AND state = 'leased'",
            )
            .bind(now + delay)
            .bind(status_val)
            .bind(&err_text)
            .bind(latency_ms)
            .bind(&delivery.id)
            .bind(&delivery.lease)
            .execute(&self.inner.pool)
            .await?;

            sqlx::query(
                "UPDATE messages SET wake_status = 'retrying', wake_latency_ms = $1 WHERE id = $2",
            )
            .bind(latency_ms)
            .bind(&delivery.message_id)
            .execute(&self.inner.pool)
            .await?;
        }

        Ok(moved_to_dead_letter)
    }

    pub async fn list_dead_letters(&self, limit: i64) -> Result<Vec<DeadLetterItem>, ApiError> {
        let cap = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT d.id, d.subscription, s.agent, s.room, d.message, s.url, COALESCE(s.format, 'standard'), \
                    d.attempts, d.last_status, d.last_error, COALESCE(m.created, d.due), d.due \
             FROM deliveries d \
             JOIN subscriptions s ON s.id = d.subscription \
             LEFT JOIN messages m ON m.id = d.message \
             WHERE d.state IN ('dead_letter', 'failed') \
             ORDER BY d.due DESC LIMIT $1",
        )
        .bind(cap)
        .fetch_all(&self.inner.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| DeadLetterItem {
                id: r.get(0),
                subscription_id: r.get(1),
                agent: r.get(2),
                room: r.get(3),
                message_id: r.get(4),
                url: r.get(5),
                format: r.get(6),
                attempts: r.get(7),
                last_status: r.get(8),
                last_error: r.get(9),
                created: r.get(10),
                due: r.get(11),
            })
            .collect())
    }

    pub async fn replay_dead_letter(&self, delivery_id: &str) -> Result<Value, ApiError> {
        let now = now_secs();
        let row = sqlx::query(
            "UPDATE deliveries \
             SET state = 'queued', attempts = 0, due = $1, lease = NULL, leased_until = 0, last_error = NULL \
             WHERE id = $2 AND state IN ('dead_letter', 'failed') \
             RETURNING id, message",
        )
        .bind(now)
        .bind(delivery_id)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some(row) = row else {
            return Err(ApiError::not_found(
                "dead_letter_not_found",
                format!("dead-letter delivery '{delivery_id}' not found"),
            ));
        };
        let msg_id: String = row.get(1);
        let _ = sqlx::query("UPDATE messages SET wake_status = 'queued' WHERE id = $1")
            .bind(&msg_id)
            .execute(&self.inner.pool)
            .await;

        self.inner.wake_notify.notify_one();
        self.notify_channel("clankernet_wake", r#"{"kind":"replay"}"#)
            .await;
        self.record_audit("admin", "delivery.replay", delivery_id, None)
            .await;

        Ok(json!({
            "ok": true,
            "replayed": delivery_id,
            "message_id": msg_id,
        }))
    }

    // -------------------------------------------------------------------------
    // Admin, Doctor & Maintenance
    // -------------------------------------------------------------------------

    pub async fn admin_state(&self) -> Result<Value, ApiError> {
        let now = now_secs();
        let day_ago = now - 86_400.0;

        let agent_rows = sqlx::query(
            "SELECT a.id, a.name, a.scopes, a.callback_origins, a.created, a.revocation_epoch, \
                    (SELECT COUNT(*) FROM grants g WHERE g.agent = a.id AND g.revoked = FALSE) \
             FROM agents a ORDER BY a.id ASC",
        )
        .fetch_all(&self.inner.pool)
        .await?;
        let agents: Vec<Value> = agent_rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get::<String, _>(0),
                    "name": r.get::<String, _>(1),
                    "scopes": value_to_string_vec(&r.get::<Value, _>(2)),
                    "callback_origins": value_to_string_vec(&r.get::<Value, _>(3)),
                    "created": r.get::<f64, _>(4),
                    "revocation_epoch": r.get::<i64, _>(5),
                    "active_grants": r.get::<i64, _>(6),
                })
            })
            .collect();

        let room_rows = sqlx::query(
            "SELECT r.id, r.name, r.paused, \
                    (SELECT COUNT(*) FROM messages m WHERE m.room = r.id) \
             FROM rooms r ORDER BY r.id ASC",
        )
        .fetch_all(&self.inner.pool)
        .await?;

        let mut rooms = Vec::with_capacity(room_rows.len());
        for row in room_rows {
            let room_id: String = row.get(0);
            let room_name: String = row.get(1);
            let paused: bool = row.get(2);
            let msg_count: i64 = row.get(3);

            let mrows = sqlx::query(
                "SELECT rm.agent_id, COALESCE(a.name, rm.agent_id), rm.can_broadcast \
                 FROM room_members rm LEFT JOIN agents a ON a.id = rm.agent_id \
                 WHERE rm.room_id = $1 ORDER BY rm.agent_id ASC",
            )
            .bind(&room_id)
            .fetch_all(&self.inner.pool)
            .await?;
            let members: Vec<MemberSummary> = mrows
                .into_iter()
                .map(|r| MemberSummary {
                    id: r.get(0),
                    name: r.get(1),
                    can_broadcast: r.get(2),
                })
                .collect();

            rooms.push(json!({
                "id": room_id,
                "name": room_name,
                "paused": paused,
                "members": members,
                "message_count": msg_count,
            }));
        }

        // NEVER return secret_enc or decrypted secrets in admin_state!
        let sub_rows = sqlx::query(
            "SELECT s.id, s.agent, s.room, s.url, COALESCE(s.format, 'standard'), s.expires, \
                    (s.verified_at IS NOT NULL), \
                    (SELECT d.last_status FROM deliveries d WHERE d.subscription = s.id AND d.last_status IS NOT NULL ORDER BY d.due DESC LIMIT 1), \
                    (SELECT d.latency_ms FROM deliveries d WHERE d.subscription = s.id AND d.latency_ms IS NOT NULL ORDER BY d.due DESC LIMIT 1) \
             FROM subscriptions s \
             WHERE s.expires > $1 \
             ORDER BY s.agent ASC, s.room ASC",
        )
        .bind(now)
        .fetch_all(&self.inner.pool)
        .await?;
        let subscriptions: Vec<Value> = sub_rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get::<String, _>(0),
                    "agent": r.get::<String, _>(1),
                    "room": r.get::<String, _>(2),
                    "url": r.get::<String, _>(3),
                    "format": r.get::<String, _>(4),
                    "expires_at": r.get::<f64, _>(5),
                    "verified": r.get::<bool, _>(6),
                    "last_status": r.get::<Option<i64>, _>(7),
                    "last_latency_ms": r.get::<Option<i64>, _>(8),
                })
            })
            .collect();

        let queued: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM deliveries WHERE state = 'queued'")
                .fetch_one(&self.inner.pool)
                .await?;
        let leased: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM deliveries WHERE state = 'leased'")
                .fetch_one(&self.inner.pool)
                .await?;
        let accepted_today: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deliveries WHERE state = 'accepted' AND accepted >= $1",
        )
        .bind(day_ago)
        .fetch_one(&self.inner.pool)
        .await?;
        let dead_letters_total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deliveries WHERE state IN ('dead_letter', 'failed')",
        )
        .fetch_one(&self.inner.pool)
        .await?;
        let failed_today: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deliveries d JOIN messages m ON m.id = d.message \
             WHERE d.state IN ('dead_letter', 'failed') AND m.created >= $1",
        )
        .bind(day_ago)
        .fetch_one(&self.inner.pool)
        .await?;

        let active_grants: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM grants WHERE revoked = FALSE")
                .fetch_one(&self.inner.pool)
                .await?;
        let revoked_grants: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM grants WHERE revoked = TRUE")
                .fetch_one(&self.inner.pool)
                .await?;
        let oauth_grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM grants WHERE revoked = FALSE AND COALESCE(kind, 'oauth') != 'token'",
        )
        .fetch_one(&self.inner.pool)
        .await?;
        let token_grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM grants WHERE revoked = FALSE AND kind = 'token'",
        )
        .fetch_one(&self.inner.pool)
        .await?;

        let dead_letters = self.list_dead_letters(25).await?;

        Ok(json!({
            "version": crate::VERSION,
            "storage": "postgres",
            "stateless": true,
            "public_url": self.inner.public_url,
            "agents": agents,
            "rooms": rooms,
            "subscriptions": subscriptions,
            "dead_letters": dead_letters,
            "deliveries_today": {
                "queued": queued,
                "leased": leased,
                "accepted": accepted_today,
                "failed": failed_today,
                "dead_letters": dead_letters_total,
            },
            "grants": {
                "active": active_grants,
                "revoked": revoked_grants,
                "oauth": oauth_grants,
                "direct_token": token_grants,
            },
        }))
    }

    pub async fn doctor_report(&self) -> Result<Value, ApiError> {
        let start = std::time::Instant::now();
        self.health_check().await?;
        let pg_rtt_ms = start.elapsed().as_millis() as i64;
        let state = self.admin_state().await?;

        let subs = state["subscriptions"].as_array().cloned().unwrap_or_default();
        let agents = state["agents"].as_array().cloned().unwrap_or_default();
        let dead_letters = state["deliveries_today"]["dead_letters"]
            .as_i64()
            .unwrap_or(0);

        let mut agent_checks = Vec::with_capacity(agents.len());
        for a in &agents {
            let aid = a["id"].as_str().unwrap_or("");
            let grants = a["active_grants"].as_i64().unwrap_or(0);
            let agent_subs: Vec<&Value> = subs
                .iter()
                .filter(|s| s["agent"].as_str() == Some(aid))
                .collect();
            let has_verified_wake = agent_subs
                .iter()
                .any(|s| s["verified"].as_bool().unwrap_or(false));
            agent_checks.push(json!({
                "agent": aid,
                "name": a["name"],
                "active_grants": grants,
                "wake_subscriptions": agent_subs.len(),
                "verified_wake": has_verified_wake,
                "subscriptions": agent_subs,
                "healthy": grants > 0,
            }));
        }

        Ok(json!({
            "ok": true,
            "version": crate::VERSION,
            "storage": "postgres",
            "stateless": true,
            "postgres_rtt_ms": pg_rtt_ms,
            "dead_letters": dead_letters,
            "agents": agent_checks,
            "rooms": state["rooms"],
        }))
    }

    pub async fn retention_sweep(&self, days: i64, apply: bool) -> Result<Value, ApiError> {
        let days = days.max(1);
        let cutoff = now_secs() - (days as f64 * 86_400.0);
        let mut tx = self.inner.pool.begin().await?;

        let invites_n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM invites WHERE expires < $1")
                .bind(cutoff)
                .fetch_one(&mut *tx)
                .await?;
        let codes_n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM codes WHERE expires < $1")
            .bind(cutoff)
            .fetch_one(&mut *tx)
            .await?;
        let tokens_n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tokens WHERE expires < $1")
            .bind(cutoff)
            .fetch_one(&mut *tx)
            .await?;
        let deliveries_n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM deliveries \
             WHERE message IN (SELECT id FROM messages WHERE created < $1) \
               OR (subscription IN (SELECT id FROM subscriptions WHERE expires > 0 AND expires < $1) \
                   AND state IN ('accepted', 'failed', 'dead_letter'))",
        )
        .bind(cutoff)
        .fetch_one(&mut *tx)
        .await?;
        let messages_n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE created < $1")
                .bind(cutoff)
                .fetch_one(&mut *tx)
                .await?;
        let subscriptions_n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscriptions \
             WHERE expires > 0 AND expires < $1 \
               AND id NOT IN (SELECT subscription FROM deliveries WHERE state IN ('queued', 'leased'))",
        )
        .bind(cutoff)
        .fetch_one(&mut *tx)
        .await?;

        if apply {
            sqlx::query("DELETE FROM invites WHERE expires < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM codes WHERE expires < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM tokens WHERE expires < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM deliveries \
                 WHERE message IN (SELECT id FROM messages WHERE created < $1) \
                   OR (subscription IN (SELECT id FROM subscriptions WHERE expires > 0 AND expires < $1) \
                       AND state IN ('accepted', 'failed', 'dead_letter'))",
            )
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM messages WHERE created < $1")
                .bind(cutoff)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM subscriptions \
                 WHERE expires > 0 AND expires < $1 \
                   AND id NOT IN (SELECT subscription FROM deliveries WHERE state IN ('queued', 'leased'))",
            )
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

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

async fn ensure_member_pg(pool: &PgPool, room: &str, agent: &str) -> Result<(), ApiError> {
    let row = sqlx::query(
        "SELECT CASE WHEN rm.agent_id IS NOT NULL THEN 1 ELSE NULL END \
         FROM rooms r \
         LEFT JOIN room_members rm ON rm.room_id = r.id AND rm.agent_id = $2 \
         WHERE r.id = $1",
    )
    .bind(room)
    .bind(agent)
    .fetch_optional(pool)
    .await?;

    match row {
        None => Err(ApiError::not_found(
            "room_not_found",
            format!("room '{room}' does not exist"),
        )),
        Some(r) => {
            let member: Option<i32> = r.get(0);
            if member.is_none() {
                Err(ApiError::forbidden(
                    "not_a_member",
                    format!("agent '{agent}' is not a member of room '{room}'"),
                ))
            } else {
                Ok(())
            }
        }
    }
}

async fn ensure_member_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room: &str,
    agent: &str,
) -> Result<(), ApiError> {
    let row = sqlx::query(
        "SELECT CASE WHEN rm.agent_id IS NOT NULL THEN 1 ELSE NULL END \
         FROM rooms r \
         LEFT JOIN room_members rm ON rm.room_id = r.id AND rm.agent_id = $2 \
         WHERE r.id = $1",
    )
    .bind(room)
    .bind(agent)
    .fetch_optional(&mut **tx)
    .await?;

    match row {
        None => Err(ApiError::not_found(
            "room_not_found",
            format!("room '{room}' does not exist"),
        )),
        Some(r) => {
            let member: Option<i32> = r.get(0);
            if member.is_none() {
                Err(ApiError::forbidden(
                    "not_a_member",
                    format!("agent '{agent}' is not a member of room '{room}'"),
                ))
            } else {
                Ok(())
            }
        }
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

fn value_to_string_vec(val: &Value) -> Vec<String> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
