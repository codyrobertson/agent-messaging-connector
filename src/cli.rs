use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::{
    crypto,
    relay::Relay,
    server,
    types::{ApiError, ServerConfig, DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL},
};

#[derive(Parser, Debug)]
#[command(name = "clankernet", version, about = "Stateless MCP agent messaging relay")]
pub struct Cli {
    /// Path to SQLite database file (defaults to CLANKER_DB, $CLANKER_DATA_DIR/relay.sqlite3,
    /// $RAILWAY_VOLUME_MOUNT_PATH/host/relay.sqlite3, or ./clankernet.db)
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the HTTP server (MCP + OAuth 2.1 + Admin/Join UI + webhook dispatcher)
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

    /// Manage direct bearer tokens for CLI / headless agents
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Manage operator-configured webhooks
    Webhook {
        #[command(subcommand)]
        action: WebhookAction,
    },

    /// Revoke all active grants and tokens for an agent
    Revoke { agent: String },

    /// Show relay rooms, agents, grants, subscriptions, and delivery stats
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
    /// Create a room (auto-creates missing agent records)
    Create {
        id: String,
        /// Comma-separated member agent IDs
        #[arg(long)]
        members: String,
        /// Optional human-readable room name
        #[arg(long)]
        name: Option<String>,
        /// Comma-separated agent IDs allowed to broadcast
        #[arg(long)]
        broadcast: Option<String>,
    },
    /// List all rooms and members
    List,
    /// Add an agent to a room
    AddMember {
        room: String,
        agent: String,
        #[arg(long)]
        broadcast: bool,
    },
    /// Pause message sending in a room
    Pause { room: String },
    /// Resume message sending in a room
    Resume { room: String },
}

#[derive(Subcommand, Debug)]
pub enum TokenAction {
    /// Mint a direct scoped bearer token for an agent
    Create {
        agent: String,
        #[arg(long, default_value_t = DEFAULT_TOKEN_TTL)]
        ttl: i64,
        #[arg(long, default_value = "")]
        label: String,
        /// Comma-separated scopes (defaults to all scopes)
        #[arg(long)]
        scopes: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum WebhookAction {
    /// Configure a persistent webhook for an agent in a room
    Set {
        agent: String,
        #[arg(long)]
        room: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        secret: String,
        #[arg(long, default_value = "standard")]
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

            let db_path = resolve_db_path(cli.db.as_deref());
            ensure_parent_dir(&db_path)?;

            let public_url = resolve_public_url(public_url, port);
            let development = dev
                || std::env::var("CLANKER_DEV").ok().as_deref() == Some("1")
                || is_loopback_http(&public_url);

            let bind_host = bind.unwrap_or_else(default_bind_host);
            let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
                // Already includes host:port or raw IPv6
                if bind_host.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) {
                    bind_host
                } else {
                    format!("[{bind_host}]:{port}")
                }
            } else {
                format!("{bind_host}:{port}")
            };

            let admin_hash = resolve_admin_hash()?;
            let signing_secret = std::env::var("CLANKER_SIGNING_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let config = ServerConfig {
                public_url,
                db_path,
                bind_addr,
                development,
                admin_hash,
                signing_secret,
            };
            server::serve(config).await
        }

        Commands::Room { action } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            match action {
                RoomAction::Create {
                    id,
                    members,
                    name,
                    broadcast,
                } => {
                    let member_list = parse_csv(&members);
                    let broadcast_list = broadcast.as_deref().map(parse_csv).unwrap_or_default();
                    let res = relay.create_room(&id, name.as_deref(), &member_list, &broadcast_list)?;
                    print_json(&serde_json::to_value(res).unwrap_or_else(|_| json!({ "ok": true })));
                }
                RoomAction::List => {
                    let state = relay.admin_state()?;
                    let rooms = state.get("rooms").cloned().unwrap_or_else(|| json!([]));
                    print_json(&rooms);
                }
                RoomAction::AddMember {
                    room,
                    agent,
                    broadcast,
                } => {
                    relay.add_member(&room, &agent, broadcast)?;
                    print_json(&json!({
                        "ok": true,
                        "room": room,
                        "agent": agent,
                        "can_broadcast": broadcast,
                    }));
                }
                RoomAction::Pause { room } => {
                    relay.set_paused(&room, true)?;
                    print_json(&json!({ "ok": true, "room": room, "paused": true }));
                }
                RoomAction::Resume { room } => {
                    relay.set_paused(&room, false)?;
                    print_json(&json!({ "ok": true, "room": room, "paused": false }));
                }
            }
            Ok(())
        }

        Commands::Invite { agent, ttl, scopes } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            let scope_list = parse_optional_scopes(scopes.as_deref());
            let res = relay.create_invite(&agent, scope_list, ttl)?;
            print_json(&res);
            Ok(())
        }

        Commands::Token { action } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            match action {
                TokenAction::Create {
                    agent,
                    ttl,
                    label,
                    scopes,
                } => {
                    let scope_list = parse_optional_scopes(scopes.as_deref());
                    let res = relay.create_direct_token(&agent, scope_list, ttl, &label)?;
                    print_json(&res);
                }
            }
            Ok(())
        }

        Commands::Webhook { action } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            match action {
                WebhookAction::Set {
                    agent,
                    room,
                    url,
                    secret,
                    format,
                } => {
                    let res = relay.set_agent_webhook(&agent, &room, &url, &secret, &format)?;
                    print_json(&res);
                }
            }
            Ok(())
        }

        Commands::Revoke { agent } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            let res = relay.revoke_agent(&agent)?;
            print_json(&serde_json::to_value(res).unwrap_or_else(|_| json!({ "ok": true, "agent": agent })));
            Ok(())
        }

        Commands::Status => {
            let relay = open_local_relay(cli.db.as_deref())?;
            let state = relay.admin_state()?;
            print_json(&state);
            Ok(())
        }

        Commands::Retention { days, apply } => {
            let relay = open_local_relay(cli.db.as_deref())?;
            let report = relay.retention_sweep(days, apply)?;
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
        if list.is_empty() { None } else { Some(list) }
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

fn resolve_db_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(db) = std::env::var("CLANKER_DB") {
        let trimmed = db.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(data_dir) = std::env::var("CLANKER_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return Path::new(trimmed).join("relay.sqlite3");
        }
    }
    if let Ok(mount) = std::env::var("RAILWAY_VOLUME_MOUNT_PATH") {
        let trimmed = mount.trim();
        if !trimmed.is_empty() {
            return Path::new(trimmed).join("host").join("relay.sqlite3");
        }
    }
    PathBuf::from("clankernet.db")
}

fn ensure_parent_dir(db_path: &Path) -> Result<(), ApiError> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!("failed to create DB directory {}: {e}", parent.display()))
            })?;
        }
    }
    Ok(())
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

fn open_local_relay(explicit_db: Option<&Path>) -> Result<Relay, ApiError> {
    let db_path = resolve_db_path(explicit_db);
    ensure_parent_dir(&db_path)?;
    let signing_secret = std::env::var("CLANKER_SIGNING_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Relay::open(ServerConfig {
        public_url: "http://127.0.0.1:8080".to_string(),
        db_path,
        bind_addr: "127.0.0.1:8080".to_string(),
        development: true,
        admin_hash: None,
        signing_secret,
    })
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
    std::fs::create_dir_all(&host_dir)
        .map_err(|e| ApiError::internal(format!("failed to create /data/host: {e}")))?;
    std::fs::set_permissions(&host_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| ApiError::internal(format!("failed to chmod /data/host: {e}")))?;

    let c_host = CString::new("/data/host")
        .map_err(|_| ApiError::internal("invalid /data/host path"))?;
    if unsafe { libc::chown(c_host.as_ptr(), UID, GID) } != 0 {
        return Err(ApiError::internal(format!(
            "failed to chown /data/host: {}",
            std::io::Error::last_os_error()
        )));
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

    tracing::info!(uid = UID, gid = GID, "dropped root privileges for /data/host");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn maybe_drop_privileges_for_railway_volume() -> Result<(), ApiError> {
    Ok(())
}

async fn run_check(base_url: &str) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let mut failed = false;

    // 1. Health
    let health_url = format!("{base}/health");
    match client.get(&health_url).send().await {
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

    // 2. OAuth Protected Resource Metadata
    let prm_url = format!("{base}/.well-known/oauth-protected-resource/mcp");
    match client.get(&prm_url).send().await {
        Ok(res) if res.status().is_success() => {
            println!("OK   /.well-known/oauth-protected-resource/mcp -> HTTP {}", res.status());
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

    // 3. OAuth Authorization Server Metadata + DCR endpoint check
    let asm_url = format!("{base}/.well-known/oauth-authorization-server");
    let mut reg_endpoint: Option<String> = None;
    match client.get(&asm_url).send().await {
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

    // 4. DCR endpoint reachable (expect 400 on empty JSON, not 404/5xx)
    let dcr_url = reg_endpoint.unwrap_or_else(|| format!("{base}/oauth/register"));
    match client.post(&dcr_url).json(&json!({})).send().await {
        Ok(res) if res.status().is_client_error() && res.status() != reqwest::StatusCode::NOT_FOUND => {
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

    // 5. /mcp unauthenticated challenge (expect 401 with WWW-Authenticate)
    let mcp_url = format!("{base}/mcp");
    let probe_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping",
        "params": {}
    });
    match client.post(&mcp_url).json(&probe_body).send().await {
        Ok(res) if res.status() == reqwest::StatusCode::UNAUTHORIZED => {
            let has_hdr = res.headers().get(reqwest::header::WWW_AUTHENTICATE).is_some();
            if has_hdr {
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
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
            .map_err(|e| ApiError::bad_request("invalid_json", format!("invalid tool args JSON: {e}")))?,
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
        return Err(ApiError::internal(format!("tool call failed (HTTP {status})")));
    }
    Ok(())
}
