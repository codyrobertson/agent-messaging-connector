use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use serde_json::{json, Value};

use crate::{
    crypto, migrate, pg,
    relay::Relay,
    server,
    types::{ApiError, ServerConfig, DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL},
};

#[derive(Parser, Debug)]
#[command(
    name = "clankernet",
    version,
    about = "Stateless PostgreSQL-backed MCP agent messaging relay"
)]
pub struct Cli {
    /// PostgreSQL connection URL (reads DATABASE_URL env var)
    #[arg(long, env = "DATABASE_URL", global = true)]
    pub database_url: Option<String>,

    /// Optional legacy SQLite database path for automatic zero-downtime v2 -> v3 migration
    #[arg(long, global = true)]
    pub sqlite_path: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the stateless HTTP server (MCP + OAuth 2.1 + SSE wakes + Admin UI + Postgres wake worker)
    Serve {
        /// Bind host address (defaults to 0.0.0.0 on Railway/Docker, 127.0.0.1 locally)
        #[arg(long)]
        bind: Option<String>,

        /// Listen port
        #[arg(long, env = "PORT", default_value = "8080")]
        port: u16,

        /// Public base URL advertised in OAuth metadata and /join
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        public_url: Option<String>,

        /// Enable development mode (allows http://127.0.0.1 callbacks)
        #[arg(long)]
        dev: bool,
    },

    /// Migrate a v1/v2 SQLite database into PostgreSQL (idempotent, encrypts webhook secrets)
    MigrateSqlite {
        /// Path to legacy SQLite file
        #[arg(long)]
        sqlite: PathBuf,
        /// Re-run even if sqlite_migrated_v3 marker is already set (still uses ON CONFLICT DO NOTHING)
        #[arg(long)]
        force: bool,
    },

    /// Stream live messages and wake events from a running ClankerNet server via SSE (/events)
    Tail {
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: String,
        /// Agent bearer token or admin bearer token
        #[arg(long, env = "CLANKER_TOKEN")]
        token: String,
        /// Optional room filter
        #[arg(long)]
        room: Option<String>,
    },

    /// Diagnose a running ClankerNet server (/health, Postgres RTT, every agent's grants & wake paths)
    Doctor {
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: String,
        #[arg(long, env = "CLANKER_ADMIN_TOKEN")]
        admin_token: String,
        /// Also fire live test probes to every active webhook
        #[arg(long)]
        test_webhooks: bool,
    },

    /// Manage rooms and membership
    Room {
        #[command(subcommand)]
        action: RoomAction,
    },

    /// Issue a one-use OAuth invite code for an agent
    Invite {
        agent: String,
        #[arg(long, default_value_t = DEFAULT_INVITE_TTL)]
        ttl: i64,
        /// Comma-separated scopes (defaults to all scopes)
        #[arg(long)]
        scopes: Option<String>,
    },

    /// Manage direct stateless bearer tokens for CLI / headless agents
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Manage operator-configured webhooks
    Webhook {
        #[command(subcommand)]
        action: WebhookAction,
    },

    /// Revoke all active grants and tokens for an agent (instant epoch invalidation)
    Revoke { agent: String },

    /// Show relay rooms, agents, grants, subscriptions, dead letters, and delivery stats
    Status,

    /// Preview or execute message/delivery retention sweep
    Retention {
        #[arg(long)]
        days: i64,
        #[arg(long)]
        apply: bool,
    },

    /// Probe a running ClankerNet server (/health, OAuth discovery, DCR, /mcp 401 challenge)
    Check { url: String },

    /// Call an MCP tool directly against a running ClankerNet server
    Call {
        #[arg(long)]
        url: String,
        #[arg(long, env = "CLANKER_TOKEN")]
        token: String,
        tool: String,
        /// JSON arguments object (defaults to {})
        args: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RoomAction {
    Create {
        id: String,
        #[arg(long)]
        members: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        broadcast: Option<String>,
    },
    List,
    AddMember {
        room: String,
        agent: String,
        #[arg(long)]
        broadcast: bool,
    },
    Pause { room: String },
    Resume { room: String },
}

#[derive(Subcommand, Debug)]
pub enum TokenAction {
    Create {
        agent: String,
        #[arg(long, default_value_t = DEFAULT_TOKEN_TTL)]
        ttl: i64,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        scopes: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum WebhookAction {
    Set {
        agent: String,
        #[arg(long)]
        room: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        secret: String,
        #[arg(long, default_value = "auto")]
        format: String,
    },
}

pub async fn run() -> Result<(), ApiError> {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            bind,
            port,
            public_url,
            dev,
        } => {
            maybe_drop_privileges_for_railway_volume()?;

            let database_url = require_database_url(cli.database_url.as_deref())?;
            let sqlite_path = resolve_optional_sqlite_path(cli.sqlite_path.as_deref());
            let public_url = resolve_public_url(public_url, port);
            let development = dev
                || std::env::var("CLANKER_DEV").ok().as_deref() == Some("1")
                || is_loopback_http(&public_url);

            let bind_host = bind.unwrap_or_else(default_bind_host);
            let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
                if bind_host
                    .rsplit_once(':')
                    .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
                {
                    bind_host
                } else {
                    format!("[{bind_host}]:{port}")
                }
            } else {
                format!("{bind_host}:{port}")
            };

            let admin_hash = resolve_admin_hash()?;
            let signing_secret = env_non_empty("CLANKER_SIGNING_SECRET");
            let master_key = env_non_empty("CLANKER_MASTER_KEY");
            let alert_webhook_url = env_non_empty("CLANKER_ALERT_WEBHOOK_URL");

            let config = ServerConfig {
                public_url,
                database_url,
                sqlite_path,
                bind_addr,
                development,
                admin_hash,
                signing_secret,
                master_key,
                alert_webhook_url,
            };
            server::serve(config).await
        }

        Commands::MigrateSqlite { sqlite, force } => {
            let database_url = require_database_url(cli.database_url.as_deref())?;
            let pool = pg::connect_and_init(&database_url).await?;
            let signing_key =
                pg::resolve_signing_key(&pool, env_non_empty("CLANKER_SIGNING_SECRET").as_deref())
                    .await?;
            let master_key = pg::resolve_master_key(
                &pool,
                env_non_empty("CLANKER_MASTER_KEY").as_deref(),
                &signing_key,
            )
            .await?;
            let report =
                migrate::migrate_sqlite_to_postgres(&sqlite, &pool, &master_key, force).await?;
            print_json(&serde_json::to_value(report).unwrap_or_else(|_| json!({ "ok": true })));
            Ok(())
        }

        Commands::Tail { url, token, room } => run_tail(&url, &token, room.as_deref()).await,

        Commands::Doctor {
            url,
            admin_token,
            test_webhooks,
        } => run_doctor(&url, &admin_token, test_webhooks).await,

        Commands::Room { action } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            match action {
                RoomAction::Create {
                    id,
                    members,
                    name,
                    broadcast,
                } => {
                    let member_list = parse_csv(&members);
                    let broadcast_list = broadcast.as_deref().map(parse_csv).unwrap_or_default();
                    let res = relay
                        .create_room(&id, name.as_deref(), &member_list, &broadcast_list)
                        .await?;
                    print_json(&serde_json::to_value(res).unwrap_or_else(|_| json!({ "ok": true })));
                }
                RoomAction::List => {
                    let state = relay.admin_state().await?;
                    let rooms = state.get("rooms").cloned().unwrap_or_else(|| json!([]));
                    print_json(&rooms);
                }
                RoomAction::AddMember {
                    room,
                    agent,
                    broadcast,
                } => {
                    relay.add_member(&room, &agent, broadcast).await?;
                    print_json(&json!({
                        "ok": true,
                        "room": room,
                        "agent": agent,
                        "can_broadcast": broadcast,
                    }));
                }
                RoomAction::Pause { room } => {
                    relay.set_paused(&room, true).await?;
                    print_json(&json!({ "ok": true, "room": room, "paused": true }));
                }
                RoomAction::Resume { room } => {
                    relay.set_paused(&room, false).await?;
                    print_json(&json!({ "ok": true, "room": room, "paused": false }));
                }
            }
            Ok(())
        }

        Commands::Invite { agent, ttl, scopes } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            let scope_list = parse_optional_scopes(scopes.as_deref());
            let res = relay.create_invite(&agent, scope_list, ttl).await?;
            print_json(&res);
            Ok(())
        }

        Commands::Token { action } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            match action {
                TokenAction::Create {
                    agent,
                    ttl,
                    label,
                    scopes,
                } => {
                    let scope_list = parse_optional_scopes(scopes.as_deref());
                    let res = relay
                        .create_direct_token(&agent, scope_list, ttl, &label)
                        .await?;
                    print_json(&res);
                }
            }
            Ok(())
        }

        Commands::Webhook { action } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            match action {
                WebhookAction::Set {
                    agent,
                    room,
                    url,
                    secret,
                    format,
                } => {
                    let res = relay
                        .set_agent_webhook(&agent, &room, &url, &secret, &format)
                        .await?;
                    print_json(&res);
                }
            }
            Ok(())
        }

        Commands::Revoke { agent } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            let res = relay.revoke_agent(&agent).await?;
            print_json(&res);
            Ok(())
        }

        Commands::Status => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            let state = relay.admin_state().await?;
            print_json(&state);
            Ok(())
        }

        Commands::Retention { days, apply } => {
            let relay = open_local_relay(cli.database_url.as_deref()).await?;
            let report = relay.retention_sweep(days, apply).await?;
            print_json(&report);
            Ok(())
        }

        Commands::Check { url } => run_check(&url).await,

        Commands::Call {
            url,
            token,
            tool,
            args,
        } => run_call(&url, &token, &tool, args.as_deref()).await,
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,tower_http=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn require_database_url(explicit: Option<&str>) -> Result<String, ApiError> {
    if let Some(u) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(u.to_string());
    }
    if let Some(u) = env_non_empty("DATABASE_URL") {
        return Ok(u);
    }
    Err(ApiError::bad_request(
        "missing_database_url",
        "DATABASE_URL is required for ClankerNet v3 (set DATABASE_URL or pass --database-url)",
    ))
}

fn resolve_optional_sqlite_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(db) = env_non_empty("CLANKER_DB") {
        return Some(PathBuf::from(db));
    }
    if let Some(data_dir) = env_non_empty("CLANKER_DATA_DIR") {
        return Some(Path::new(&data_dir).join("relay.sqlite3"));
    }
    if let Some(mount) = env_non_empty("RAILWAY_VOLUME_MOUNT_PATH") {
        return Some(Path::new(&mount).join("host").join("relay.sqlite3"));
    }
    let fallback = PathBuf::from("/data/host/relay.sqlite3");
    if fallback.exists() {
        return Some(fallback);
    }
    None
}

fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_optional_scopes(raw: Option<&str>) -> Option<Vec<String>> {
    let s = raw?.trim();
    if s.is_empty() {
        None
    } else {
        let list = parse_csv(s);
        if list.is_empty() {
            None
        } else {
            Some(list)
        }
    }
}

fn default_bind_host() -> String {
    if std::env::var_os("RAILWAY_ENVIRONMENT").is_some()
        || std::env::var_os("RAILWAY_PUBLIC_DOMAIN").is_some()
        || std::env::var_os("RAILWAY_VOLUME_MOUNT_PATH").is_some()
        || Path::new("/.dockerenv").exists()
    {
        "0.0.0.0".to_string()
    } else {
        "127.0.0.1".to_string()
    }
}

fn resolve_public_url(explicit: Option<String>, port: u16) -> String {
    if let Some(u) = explicit.map(|s| s.trim().trim_end_matches('/').to_string()) {
        if !u.is_empty() {
            return u;
        }
    }
    if let Ok(domain) = std::env::var("RAILWAY_PUBLIC_DOMAIN") {
        let d = domain.trim().trim_end_matches('/');
        if !d.is_empty() {
            return if d.starts_with("http://") || d.starts_with("https://") {
                d.to_string()
            } else {
                format!("https://{d}")
            };
        }
    }
    format!("http://127.0.0.1:{port}")
}

fn is_loopback_http(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
        )
}

fn resolve_admin_hash() -> Result<Option<String>, ApiError> {
    if let Ok(hash) = std::env::var("CLANKER_ADMIN_HASH") {
        let h = hash.trim().to_ascii_lowercase();
        if !h.is_empty() {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ApiError::bad_request(
                    "invalid_config",
                    "CLANKER_ADMIN_HASH must be a 64-character hex SHA-256 digest",
                ));
            }
            return Ok(Some(h));
        }
    }
    if let Ok(token) = std::env::var("CLANKER_ADMIN_TOKEN") {
        let t = token.trim();
        if !t.is_empty() {
            return Ok(Some(crypto::sha256_hex(t)));
        }
    }
    Ok(None)
}

async fn open_local_relay(explicit_db_url: Option<&str>) -> Result<Relay, ApiError> {
    let database_url = require_database_url(explicit_db_url)?;
    let public_url = env_non_empty("CLANKER_PUBLIC_URL")
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    Relay::open(ServerConfig {
        public_url,
        database_url,
        sqlite_path: None,
        bind_addr: "127.0.0.1:8080".to_string(),
        development: true,
        admin_hash: None,
        signing_secret: env_non_empty("CLANKER_SIGNING_SECRET"),
        master_key: env_non_empty("CLANKER_MASTER_KEY"),
        alert_webhook_url: env_non_empty("CLANKER_ALERT_WEBHOOK_URL"),
    })
    .await
}

fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(_) => println!("{value}"),
    }
}

#[cfg(target_os = "linux")]
fn maybe_drop_privileges_for_railway_volume() -> Result<(), ApiError> {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;

    const UID: u32 = 65532;
    const GID: u32 = 65532;

    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root {
        return Ok(());
    }
    let data_dir = Path::new("/data");
    if !data_dir.exists() {
        return Ok(());
    }

    let host_dir = data_dir.join("host");
    let _ = std::fs::create_dir_all(&host_dir);
    let _ = std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o700));
    if let Ok(c_host) = CString::new("/data/host") {
        let _ = unsafe { libc::chown(c_host.as_ptr(), UID, GID) };
    }

    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(ApiError::internal(format!(
            "setgroups failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::setgid(GID) } != 0 {
        return Err(ApiError::internal(format!(
            "setgid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::setuid(UID) } != 0 {
        return Err(ApiError::internal(format!(
            "setuid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    tracing::info!(uid = UID, gid = GID, "dropped root privileges");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn maybe_drop_privileges_for_railway_volume() -> Result<(), ApiError> {
    Ok(())
}

async fn run_tail(base_url: &str, token: &str, room: Option<&str>) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let mut events_url = format!("{base}/events");
    if let Some(r) = room.filter(|s| !s.trim().is_empty()) {
        events_url.push_str(&format!("?room={}", r.trim()));
    }

    let client = reqwest::Client::builder()
        .tcp_nodelay(true)
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let resp = client
        .get(&events_url)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("SSE connection failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(ApiError::internal(format!(
            "SSE endpoint returned HTTP {}",
            resp.status()
        )));
    }

    eprintln!("Connected to {events_url} (Ctrl-C to exit)");
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| ApiError::internal(format!("SSE read error: {e}")))?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find("\n\n") {
            let block = buf[..pos].to_string();
            buf = buf[pos + 2..].to_string();
            for line in block.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        let kind = v["kind"].as_str().unwrap_or("event");
                        let room = v["room"].as_str().unwrap_or("-");
                        let sender = v["sender"].as_str().unwrap_or("-");
                        let rcpt = v["recipient"].as_str().unwrap_or("-");
                        match kind {
                            "message.created" => {
                                let body = v["body"].as_str().unwrap_or("");
                                println!("[{room}] {sender} -> {rcpt}: {body}");
                            }
                            "wake.delivered" => {
                                let st = v["http_status"].as_i64().unwrap_or(200);
                                let ms = v["latency_ms"].as_i64().unwrap_or(0);
                                println!("[{room}] WAKE OK ({rcpt}) HTTP {st} in {ms}ms");
                            }
                            "wake.dead_letter" => {
                                let st = v["http_status"].as_i64().unwrap_or(0);
                                println!("[{room}] WAKE DEAD LETTER ({rcpt}) HTTP {st}");
                            }
                            _ => println!("{trimmed}"),
                        }
                    } else {
                        println!("{trimmed}");
                    }
                }
            }
        }
    }
    Ok(())
}

async fn run_doctor(
    base_url: &str,
    admin_token: &str,
    test_webhooks: bool,
) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let health_resp = client
        .get(format!("{base}/health"))
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("health check failed: {e}")))?;
    let health_ok = health_resp.status().is_success();
    let health_json: Value = health_resp.json().await.unwrap_or(Value::Null);
    println!(
        "{} /health -> {}",
        if health_ok { "OK  " } else { "FAIL" },
        health_json
    );

    let doc_resp = client
        .get(format!("{base}/admin/api/doctor"))
        .bearer_auth(admin_token)
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("doctor request failed: {e}")))?;

    if !doc_resp.status().is_success() {
        return Err(ApiError::internal(format!(
            "/admin/api/doctor returned HTTP {}",
            doc_resp.status()
        )));
    }

    let report: Value = doc_resp
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("invalid doctor JSON: {e}")))?;

    println!(
        "OK   Postgres RTT: {}ms | Dead Letters: {}",
        report["postgres_rtt_ms"].as_i64().unwrap_or(0),
        report["dead_letters"].as_i64().unwrap_or(0)
    );

    let mut any_failed = !health_ok;
    if let Some(agents) = report["agents"].as_array() {
        for a in agents {
            let aid = a["agent"].as_str().unwrap_or("?");
            let grants = a["active_grants"].as_i64().unwrap_or(0);
            let subs = a["wake_subscriptions"].as_i64().unwrap_or(0);
            let verified = a["verified_wake"].as_bool().unwrap_or(false);
            let tag = if grants > 0 { "OK  " } else { "WARN" };
            println!(
                "{tag} agent={aid} active_grants={grants} wake_subs={subs} verified_wake={verified}"
            );

            if test_webhooks {
                if let Some(sub_arr) = a["subscriptions"].as_array() {
                    for sub in sub_arr {
                        let room = sub["room"].as_str().unwrap_or("");
                        let test_res = client
                            .post(format!("{base}/admin/api/webhooks/test"))
                            .bearer_auth(admin_token)
                            .json(&json!({ "agent": aid, "room": room }))
                            .send()
                            .await;
                        match test_res {
                            Ok(r) => {
                                let body: Value = r.json().await.unwrap_or(Value::Null);
                                let ok = body["ok"].as_bool().unwrap_or(false);
                                if !ok {
                                    any_failed = true;
                                }
                                println!(
                                    "     {} webhook test {aid}/{room}: HTTP {} ({}ms)",
                                    if ok { "OK  " } else { "FAIL" },
                                    body["http_status"].as_i64().unwrap_or(0),
                                    body["latency_ms"].as_i64().unwrap_or(0),
                                );
                            }
                            Err(e) => {
                                any_failed = true;
                                println!("     FAIL webhook test {aid}/{room}: {e}");
                            }
                        }
                    }
                }
            }
        }
    }

    if any_failed {
        return Err(ApiError::internal("doctor reported one or more failures"));
    }
    Ok(())
}

async fn run_check(base_url: &str) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let mut failed = false;

    match client.get(format!("{base}/health")).send().await {
        Ok(res) if res.status().is_success() => {
            let body: Value = res.json().await.unwrap_or(Value::Null);
            println!("OK   /health -> {body}");
        }
        Ok(res) => {
            failed = true;
            println!("FAIL /health -> HTTP {}", res.status());
        }
        Err(e) => {
            failed = true;
            println!("FAIL /health -> {e}");
        }
    }

    match client
        .get(format!("{base}/.well-known/oauth-protected-resource/mcp"))
        .send()
        .await
    {
        Ok(res) if res.status().is_success() => {
            println!(
                "OK   /.well-known/oauth-protected-resource/mcp -> HTTP {}",
                res.status()
            );
        }
        Ok(res) => {
            failed = true;
            println!(
                "FAIL /.well-known/oauth-protected-resource/mcp -> HTTP {}",
                res.status()
            );
        }
        Err(e) => {
            failed = true;
            println!("FAIL /.well-known/oauth-protected-resource/mcp -> {e}");
        }
    }

    let mut reg_endpoint: Option<String> = None;
    match client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
    {
        Ok(res) if res.status().is_success() => {
            let body: Value = res.json().await.unwrap_or(Value::Null);
            reg_endpoint = body
                .get("registration_endpoint")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let cimd = body
                .get("client_id_metadata_document_supported")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            println!(
                "OK   /.well-known/oauth-authorization-server -> dcr={} cimd={cimd}",
                reg_endpoint.is_some()
            );
        }
        Ok(res) => {
            failed = true;
            println!(
                "FAIL /.well-known/oauth-authorization-server -> HTTP {}",
                res.status()
            );
        }
        Err(e) => {
            failed = true;
            println!("FAIL /.well-known/oauth-authorization-server -> {e}");
        }
    }

    let dcr_url = reg_endpoint.unwrap_or_else(|| format!("{base}/oauth/register"));
    match client.post(&dcr_url).json(&json!({})).send().await {
        Ok(res)
            if res.status().is_client_error()
                && res.status() != reqwest::StatusCode::NOT_FOUND =>
        {
            println!("OK   POST /oauth/register -> reachable (HTTP {})", res.status());
        }
        Ok(res) => {
            failed = true;
            println!("FAIL POST /oauth/register -> unexpected HTTP {}", res.status());
        }
        Err(e) => {
            failed = true;
            println!("FAIL POST /oauth/register -> {e}");
        }
    }

    let probe_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping",
        "params": {}
    });
    match client.post(format!("{base}/mcp")).json(&probe_body).send().await {
        Ok(res) if res.status() == reqwest::StatusCode::UNAUTHORIZED => {
            if res.headers().get(reqwest::header::WWW_AUTHENTICATE).is_some() {
                println!("OK   POST /mcp (unauth) -> 401 with WWW-Authenticate");
            } else {
                failed = true;
                println!("FAIL POST /mcp (unauth) -> 401 missing WWW-Authenticate");
            }
        }
        Ok(res) => {
            failed = true;
            println!("FAIL POST /mcp (unauth) -> expected 401, got HTTP {}", res.status());
        }
        Err(e) => {
            failed = true;
            println!("FAIL POST /mcp (unauth) -> {e}");
        }
    }

    if failed {
        return Err(ApiError::internal("one or more checks failed"));
    }
    Ok(())
}

async fn run_call(
    base_url: &str,
    token: &str,
    tool: &str,
    args_raw: Option<&str>,
) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let mcp_url = if base.ends_with("/mcp") {
        base.to_string()
    } else {
        format!("{base}/mcp")
    };

    let arguments: Value = match args_raw {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| {
            ApiError::bad_request("invalid_json", format!("invalid tool args JSON: {e}"))
        })?,
        _ => json!({}),
    };

    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": arguments
        }
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let res = client
        .post(&mcp_url)
        .bearer_auth(token)
        .header("MCP-Protocol-Version", crate::types::DEFAULT_MCP_VERSION)
        .json(&payload)
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("request failed: {e}")))?;

    let status = res.status();
    let body: Value = res
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("invalid JSON response (HTTP {status}): {e}")))?;

    print_json(&body);
    if !status.is_success() || body.get("error").is_some() {
        return Err(ApiError::internal(format!(
            "tool call failed (HTTP {status})"
        )));
    }
    Ok(())
}
