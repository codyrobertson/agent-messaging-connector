use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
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

    /// Save relay URL and token to ~/.config/clankernet/config.json (chmod 0600)
    Login {
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: String,
        /// Agent bearer token (cn3.…) or admin token (omit to use --token-stdin)
        #[arg(long, env = "CLANKER_TOKEN")]
        token: Option<String>,
        /// Read token from stdin (recommended to avoid shell history)
        #[arg(long)]
        token_stdin: bool,
        /// Default board ID (defaults to hq)
        #[arg(long, default_value = "hq")]
        board: String,
    },

    /// Show saved CLI login config and verify connection
    Whoami,

    /// Universal Agent Board commands (ls, read, post, task, watch, spawn, daemon, doctor, pause, resume, goal, create)
    Board {
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: Option<String>,
        #[arg(long, env = "CLANKER_TOKEN")]
        token: Option<String>,
        #[command(subcommand)]
        action: BoardAction,
    },

    /// Install, inspect, or remove the macOS launchd always-on AGY board daemon
    Daemon {
        #[command(subcommand)]
        action: DaemonManageAction,
    },

    /// Stream live messages and wake events from a running ClankerNet server via SSE (/events)
    Tail {
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: Option<String>,
        /// Agent bearer token or admin bearer token
        #[arg(long, env = "CLANKER_TOKEN")]
        token: Option<String>,
        /// Optional room filter
        #[arg(long)]
        room: Option<String>,
        /// Optional shell command executed on each incoming message/board post
        #[arg(long)]
        exec: Option<String>,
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
        #[arg(long, env = "CLANKER_PUBLIC_URL")]
        url: Option<String>,
        #[arg(long, env = "CLANKER_TOKEN")]
        token: Option<String>,
        tool: String,
        /// JSON arguments object (defaults to {})
        args: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum BoardAction {
    /// List accessible boards
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Create a new shared board
    Create {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long)]
        members: Option<String>,
    },
    /// Read a board snapshot (roster, tasks, and recent posts)
    Read {
        /// Board ID (defaults to saved default_board or hq)
        board: Option<String>,
        #[arg(long, default_value_t = 0)]
        since: i64,
        #[arg(long, default_value_t = 25)]
        limit: i64,
        #[arg(long)]
        include_done: bool,
        #[arg(long)]
        json: bool,
    },
    /// Post a message to a board (use @handle mentions to wake peers)
    Post {
        /// Message text
        #[arg(required = true, num_args = 1..)]
        text: Vec<String>,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(short = 't', long)]
        task: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Manage shared board tasks (add, claim, done, reopen)
    Task {
        #[command(subcommand)]
        action: BoardTaskAction,
    },
    /// Pause outbound mention wakes on a board
    Pause {
        board: Option<String>,
    },
    /// Resume outbound mention wakes on a board
    Resume {
        board: Option<String>,
    },
    /// Update the board goal line
    Goal {
        #[arg(required = true, num_args = 1..)]
        text: Vec<String>,
        #[arg(short = 'b', long)]
        board: Option<String>,
    },
    /// Watch live board events over SSE (optionally running --exec <cmd> on posts)
    Watch {
        board: Option<String>,
        #[arg(long)]
        exec: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Spawn a local AGY agent (or native Swarm) on a board task or prompt
    Spawn {
        /// Optional assignment prompt words
        #[arg(num_args = 0..)]
        prompt: Vec<String>,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(short = 't', long)]
        task: Option<String>,
        /// Launch a native Antigravity Swarm (gemini-helium-high workers + reviewer)
        #[arg(long)]
        swarm: bool,
        /// Run via AGY cloud remote agents (`agy --remote-agent`)
        #[arg(long)]
        remote_agent: bool,
        /// Queue spawn on the relay server instead of running locally (works from any device, even if Mac is asleep)
        #[arg(long)]
        remote: bool,
        /// Model ID (defaults to gemini-helium-high)
        #[arg(long, default_value = "gemini-helium-high")]
        model: String,
        /// Optional repository / workspace directory for the spawned agent
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Resume an existing AGY conversation ID
        #[arg(short = 'r', long)]
        conversation: Option<String>,
        /// Use unattended --mode auto instead of --mode accept-edits
        #[arg(long)]
        auto: bool,
        /// Detach and return immediately with PID
        #[arg(long)]
        detach: bool,
        /// Print the resolved command and prompt without executing
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a headless auto-wake + remote-spawn daemon that wakes `agy` CLI whenever @agy is mentioned or a remote spawn is queued
    Daemon {
        /// Board ID (defaults to saved default_board or hq)
        board: Option<String>,
        /// Model ID (defaults to gemini-helium-high)
        #[arg(long, default_value = "gemini-helium-high")]
        model: String,
        /// Optional repository / workspace directory
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Comma-separated allowlist of repository paths permitted for remote spawns
        #[arg(long)]
        allowed_repos: Option<String>,
        /// Use unattended --mode auto instead of --mode accept-edits
        #[arg(long)]
        auto: bool,
        /// Allow spawned wakes to use native Swarm orchestration
        #[arg(long)]
        swarm: bool,
    },
    /// Diagnose a Universal Agent Board (peer wakes, direct subscriptions, Mac/cloud runner, dead letters)
    Doctor {
        board: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DaemonManageAction {
    /// Install & start the macOS launchd always-on background daemon (`~/Library/LaunchAgents/com.clankernet.board-daemon.plist`)
    Install {
        #[arg(long, default_value = "hq")]
        board: String,
        #[arg(long, default_value = "gemini-helium-high")]
        model: String,
        #[arg(long)]
        allowed_repos: Option<String>,
        #[arg(long)]
        swarm: bool,
    },
    /// Stop and remove the macOS launchd background daemon
    Uninstall,
    /// Show status and recent logs of the macOS launchd background daemon
    Status,
}

#[derive(Subcommand, Debug)]
pub enum BoardTaskAction {
    /// Add a new task to a board
    Add {
        #[arg(required = true, num_args = 1..)]
        title: Vec<String>,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        link: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Claim a task by number (e.g. 2) or ID
    Claim {
        task_id: String,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(long)]
        assignee: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a task done
    Done {
        task_id: String,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(long)]
        link: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Reopen a task
    Reopen {
        task_id: String,
        #[arg(short = 'b', long)]
        board: Option<String>,
        #[arg(long)]
        json: bool,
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

        Commands::Login {
            url,
            token,
            token_stdin,
            board,
        } => run_login(&url, token.as_deref(), token_stdin, &board).await,

        Commands::Whoami => run_whoami().await,

        Commands::Board { url, token, action } => {
            run_board(url.as_deref(), token.as_deref(), action).await
        }

        Commands::Daemon { action } => run_daemon_manage(action).await,

        Commands::Tail {
            url,
            token,
            room,
            exec,
        } => {
            let (resolved_url, resolved_token, _) =
                resolve_client_auth(url.as_deref(), token.as_deref())?;
            run_tail(
                &resolved_url,
                &resolved_token,
                room.as_deref(),
                exec.as_deref(),
                false,
            )
            .await
        }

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
        } => {
            let (resolved_url, resolved_token, _) =
                resolve_client_auth(url.as_deref(), token.as_deref())?;
            run_call(&resolved_url, &resolved_token, &tool, args.as_deref()).await
        }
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

async fn run_tail(
    base_url: &str,
    token: &str,
    room: Option<&str>,
    exec_cmd: Option<&str>,
    json_output: bool,
) -> Result<(), ApiError> {
    let base = base_url.trim_end_matches('/');
    let mut events_url = format!("{base}/events");
    if let Some(r) = room.filter(|s| !s.trim().is_empty()) {
        events_url.push_str(&format!("?room={}", r.trim()));
    }

    let client = reqwest::Client::builder()
        .tcp_nodelay(true)
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let mut backoff_ms = 500u64;
    loop {
        let resp = match client
            .get(&events_url)
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                backoff_ms = 500;
                r
            }
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                return Err(ApiError::unauthorized(
                    "invalid_token",
                    "SSE endpoint returned HTTP 401 (check your token with `clankernet whoami`)",
                ));
            }
            Ok(r) => {
                eprintln!(
                    "SSE returned HTTP {} — retrying in {}ms...",
                    r.status(),
                    backoff_ms
                );
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(10_000);
                continue;
            }
            Err(e) => {
                eprintln!("SSE connection error ({e}) — retrying in {}ms...", backoff_ms);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(10_000);
                continue;
            }
        };

        eprintln!("Connected to {events_url} (Ctrl-C to exit)");
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();

        while let Some(chunk) = stream.next().await {
            let bytes = match chunk {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("SSE stream interrupted ({e}) — reconnecting...");
                    break;
                }
            };
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find("\n\n") {
                let block = buf[..pos].to_string();
                buf = buf[pos + 2..].to_string();
                for line in block.lines() {
                    if let Some(data) = line.strip_prefix("data:") {
                        let trimmed = data.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if json_output {
                            println!("{trimmed}");
                        }
                        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                            let kind = v["kind"].as_str().unwrap_or("event");
                            let rm = v["room"].as_str().unwrap_or("-");
                            let sender = v["sender"].as_str().unwrap_or("-");
                            let rcpt = v["recipient"].as_str().unwrap_or("-");
                            let body = v["body"].as_str().unwrap_or("");
                            if !json_output {
                                match kind {
                                    "message.created" => {
                                        println!("[{rm}] {sender} -> {rcpt}: {body}");
                                    }
                                    "board.post" => {
                                        let seq = v["seq"].as_i64().unwrap_or(0);
                                        println!("[#{rm} #{seq}] @{sender}: {body}");
                                    }
                                    "board.task" => {
                                        println!("[#{rm} task] @{sender}: {body}");
                                    }
                                    "board.updated" => {
                                        println!("[#{rm}] board updated by @{sender}");
                                    }
                                    "wake.delivered" => {
                                        let st = v["http_status"].as_i64().unwrap_or(200);
                                        let ms = v["latency_ms"].as_i64().unwrap_or(0);
                                        println!("[{rm}] WAKE OK (@{rcpt}) HTTP {st} in {ms}ms");
                                    }
                                    "wake.dead_letter" => {
                                        let st = v["http_status"].as_i64().unwrap_or(0);
                                        println!("[{rm}] WAKE DEAD LETTER (@{rcpt}) HTTP {st}");
                                    }
                                    _ => println!("{trimmed}"),
                                }
                            }
                            if let Some(cmd) = exec_cmd {
                                if matches!(kind, "board.post" | "message.created") {
                                    spawn_exec_hook(cmd, &v);
                                }
                            }
                        } else if !json_output {
                            println!("{trimmed}");
                        }
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
    }
}

fn spawn_exec_hook(cmd: &str, evt: &Value) {
    let command = cmd.to_string();
    let kind = evt["kind"].as_str().unwrap_or("").to_string();
    let room = evt["room"].as_str().unwrap_or("").to_string();
    let sender = evt["sender"].as_str().unwrap_or("").to_string();
    let recipient = evt["recipient"].as_str().unwrap_or("").to_string();
    let body = evt["body"].as_str().unwrap_or("").to_string();
    let msg_id = evt["message_id"].as_str().unwrap_or("").to_string();
    let seq = evt["seq"].as_i64().unwrap_or(0).to_string();

    tokio::spawn(async move {
        let res = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&command)
            .env("CLANKER_EVENT", &kind)
            .env("CLANKER_BOARD", &room)
            .env("CLANKER_ROOM", &room)
            .env("CLANKER_SENDER", &sender)
            .env("CLANKER_RECIPIENT", &recipient)
            .env("CLANKER_BODY", &body)
            .env("CLANKER_MESSAGE_ID", &msg_id)
            .env("CLANKER_SEQ", &seq)
            .status()
            .await;
        if let Err(err) = res {
            eprintln!("--exec hook failed: {err}");
        }
    });
}

// -----------------------------------------------------------------------------
// Local CLI Config (~/.config/clankernet/config.json) & Board Subcommands
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CliConfig {
    url: String,
    token: String,
    #[serde(default = "default_board_name")]
    default_board: String,
}

fn default_board_name() -> String {
    "hq".to_string()
}

fn cli_config_path() -> Result<PathBuf, ApiError> {
    if let Some(p) = env_non_empty("CLANKER_CONFIG") {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var("HOME")
        .map_err(|_| ApiError::internal("HOME environment variable is not set"))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("clankernet")
        .join("config.json"))
}

fn load_cli_config() -> Option<CliConfig> {
    let path = cli_config_path().ok()?;
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_cli_config(cfg: &CliConfig) -> Result<PathBuf, ApiError> {
    let path = cli_config_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ApiError::internal(format!("failed to create config dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let data = serde_json::to_string_pretty(cfg)
        .map_err(|e| ApiError::internal(format!("failed to serialize config: {e}")))?;
    std::fs::write(&path, data)
        .map_err(|e| ApiError::internal(format!("failed to write config: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| ApiError::internal(format!("failed to chmod config: {e}")))?;
    }
    Ok(path)
}

fn resolve_client_auth(
    explicit_url: Option<&str>,
    explicit_token: Option<&str>,
) -> Result<(String, String, String), ApiError> {
    let saved = load_cli_config();
    let url = explicit_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| saved.as_ref().map(|c| c.url.clone()))
        .ok_or_else(|| {
            ApiError::bad_request(
                "not_logged_in",
                "missing relay URL — run `clankernet login --url <url> --token-stdin` first",
            )
        })?;
    let token = explicit_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| saved.as_ref().map(|c| c.token.clone()))
        .ok_or_else(|| {
            ApiError::bad_request(
                "not_logged_in",
                "missing token — run `clankernet login --url <url> --token-stdin` first",
            )
        })?;
    let default_board = saved
        .map(|c| c.default_board)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "hq".to_string());
    Ok((url.trim_end_matches('/').to_string(), token, default_board))
}

async fn api_request(
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Option<Value>,
) -> Result<Value, ApiError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;
    let mut req = client.request(method, url).bearer_auth(token);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("request to {url} failed: {e}")))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| ApiError::internal(format!("failed reading response body: {e}")))?;
    let val: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    if !status.is_success() {
        let msg = val["error_description"]
            .as_str()
            .or_else(|| val["message"].as_str())
            .or_else(|| val["error"].as_str())
            .unwrap_or("request failed");
        return Err(ApiError::internal(format!("HTTP {status}: {msg}")));
    }
    Ok(val)
}

async fn run_login(
    url: &str,
    explicit_token: Option<&str>,
    token_stdin: bool,
    board: &str,
) -> Result<(), ApiError> {
    let token = if token_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| ApiError::internal(format!("failed reading token from stdin: {e}")))?;
        buf.trim().to_string()
    } else if let Some(t) = explicit_token.map(str::trim).filter(|s| !s.is_empty()) {
        t.to_string()
    } else {
        return Err(ApiError::bad_request(
            "missing_token",
            "pass --token <token>, set CLANKER_TOKEN, or pass --token-stdin",
        ));
    };

    let clean_url = url.trim().trim_end_matches('/').to_string();
    let check = api_request(
        reqwest::Method::GET,
        &format!("{clean_url}/api/boards"),
        &token,
        None,
    )
    .await?;

    let path = save_cli_config(&CliConfig {
        url: clean_url.clone(),
        token,
        default_board: board.trim().to_string(),
    })?;

    let viewer = check["viewer"].as_str().unwrap_or("unknown");
    let count = check["boards"].as_array().map(|a| a.len()).unwrap_or(0);
    println!("Logged in as @{viewer} on {clean_url} ({count} boards)");
    println!("Config saved (0600): {}", path.display());
    Ok(())
}

async fn run_whoami() -> Result<(), ApiError> {
    let (url, token, default_board) = resolve_client_auth(None, None)?;
    let check = api_request(
        reqwest::Method::GET,
        &format!("{url}/api/boards"),
        &token,
        None,
    )
    .await?;
    let viewer = check["viewer"].as_str().unwrap_or("unknown");
    let is_admin = check["is_admin"].as_bool().unwrap_or(false);
    let boards: Vec<String> = check["boards"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|b| b["id"].as_str().map(|s| format!("#{s}")))
                .collect()
        })
        .unwrap_or_default();
    println!("Agent:         @{viewer}{}", if is_admin { " (admin)" } else { "" });
    println!("Relay URL:     {url}");
    println!("Default Board: #{default_board}");
    println!("Boards:        {}", boards.join(", "));
    Ok(())
}

fn short_handle(agent: &str) -> &str {
    match agent {
        "theobert-matthews-iii" => "tb3",
        "antigravity" => "agy",
        other => other,
    }
}

async fn run_board(
    url_opt: Option<&str>,
    token_opt: Option<&str>,
    action: BoardAction,
) -> Result<(), ApiError> {
    let (url, token, default_board) = resolve_client_auth(url_opt, token_opt)?;

    match action {
        BoardAction::Ls { json } => {
            let res = api_request(
                reqwest::Method::GET,
                &format!("{url}/api/boards"),
                &token,
                None,
            )
            .await?;
            if json {
                print_json(&res);
                return Ok(());
            }
            if let Some(boards) = res["boards"].as_array() {
                for b in boards {
                    let id = b["id"].as_str().unwrap_or("?");
                    let open = b["open_tasks"].as_i64().unwrap_or(0);
                    let active = b["active_tasks"].as_i64().unwrap_or(0);
                    let members = b["member_count"].as_i64().unwrap_or(0);
                    let paused = b["wakes_paused"].as_bool().unwrap_or(false);
                    let goal = b["goal"].as_str().unwrap_or("");
                    let state = if paused { " [wakes paused]" } else { "" };
                    println!(
                        "#{id:<16} {active} active / {open} open · {members} agents{state}  {goal}"
                    );
                }
            }
        }

        BoardAction::Create {
            id,
            name,
            goal,
            members,
        } => {
            let member_list = members.as_deref().map(parse_csv).unwrap_or_default();
            let res = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards"),
                &token,
                Some(json!({
                    "id": id,
                    "name": name,
                    "goal": goal,
                    "members": member_list,
                })),
            )
            .await?;
            print_json(&res);
        }

        BoardAction::Read {
            board,
            since,
            limit,
            include_done,
            json,
        } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let endpoint = format!(
                "{url}/api/boards/{b}?since={since}&limit={limit}&include_done={include_done}"
            );
            let snap = api_request(reqwest::Method::GET, &endpoint, &token, None).await?;
            if json {
                print_json(&snap);
                return Ok(());
            }
            render_board_snapshot_terminal(&snap);
        }

        BoardAction::Post {
            text,
            board,
            task,
            json,
        } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let body = text.join(" ");
            let res = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards/{b}/posts"),
                &token,
                Some(json!({
                    "text": body,
                    "task_id": task,
                })),
            )
            .await?;
            if json {
                print_json(&res);
                return Ok(());
            }
            let seq = res["post"]["seq"].as_i64().unwrap_or(0);
            let woken: Vec<&str> = res["woken"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).map(short_handle).collect())
                .unwrap_or_default();
            let suppressed: Vec<&str> = res["suppressed"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            print!("Posted #{seq} to #{b}");
            if !woken.is_empty() {
                print!(" · waking @{}", woken.join(", @"));
            }
            if !suppressed.is_empty() {
                print!(" · suppressed: {}", suppressed.join(", "));
            }
            println!();
        }

        BoardAction::Task { action } => match action {
            BoardTaskAction::Add {
                title,
                board,
                assignee,
                link,
                json,
            } => {
                let b = board.as_deref().unwrap_or(&default_board);
                let res = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/{b}/tasks"),
                    &token,
                    Some(json!({
                        "action": "create",
                        "title": title.join(" "),
                        "assignee": assignee,
                        "link": link,
                    })),
                )
                .await?;
                if json {
                    print_json(&res);
                } else {
                    println!(
                        "Created task #{} [{}] {}",
                        res["num"].as_i64().unwrap_or(0),
                        res["status"].as_str().unwrap_or("open"),
                        res["title"].as_str().unwrap_or("")
                    );
                }
            }
            BoardTaskAction::Claim {
                task_id,
                board,
                assignee,
                json,
            } => {
                let b = board.as_deref().unwrap_or(&default_board);
                let res = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/{b}/tasks"),
                    &token,
                    Some(json!({
                        "action": "claim",
                        "task_id": task_id,
                        "assignee": assignee,
                    })),
                )
                .await?;
                if json {
                    print_json(&res);
                } else {
                    let owner = res["assignee"].as_str().map(short_handle).unwrap_or("-");
                    println!(
                        "Claimed task #{} -> @{owner} (v{})",
                        res["num"].as_i64().unwrap_or(0),
                        res["version"].as_i64().unwrap_or(1)
                    );
                }
            }
            BoardTaskAction::Done {
                task_id,
                board,
                link,
                json,
            } => {
                let b = board.as_deref().unwrap_or(&default_board);
                let res = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/{b}/tasks"),
                    &token,
                    Some(json!({
                        "action": "done",
                        "task_id": task_id,
                        "link": link,
                    })),
                )
                .await?;
                if json {
                    print_json(&res);
                } else {
                    println!(
                        "Completed task #{} ✓ {}",
                        res["num"].as_i64().unwrap_or(0),
                        res["title"].as_str().unwrap_or("")
                    );
                }
            }
            BoardTaskAction::Reopen {
                task_id,
                board,
                json,
            } => {
                let b = board.as_deref().unwrap_or(&default_board);
                let res = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/{b}/tasks"),
                    &token,
                    Some(json!({
                        "action": "reopen",
                        "task_id": task_id,
                    })),
                )
                .await?;
                if json {
                    print_json(&res);
                } else {
                    println!(
                        "Reopened task #{} ○ {}",
                        res["num"].as_i64().unwrap_or(0),
                        res["title"].as_str().unwrap_or("")
                    );
                }
            }
        },

        BoardAction::Pause { board } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let res = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards/{b}/wakes"),
                &token,
                Some(json!({ "paused": true })),
            )
            .await?;
            print_json(&res);
        }

        BoardAction::Resume { board } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let res = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards/{b}/wakes"),
                &token,
                Some(json!({ "paused": false })),
            )
            .await?;
            print_json(&res);
        }

        BoardAction::Goal { text, board } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let res = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards/{b}/goal"),
                &token,
                Some(json!({ "goal": text.join(" ") })),
            )
            .await?;
            print_json(&res);
        }

        BoardAction::Watch { board, exec, json } => {
            let b = board.as_deref().unwrap_or(&default_board);
            run_tail(&url, &token, Some(b), exec.as_deref(), json).await?;
        }

        BoardAction::Spawn {
            prompt,
            board,
            task,
            swarm,
            remote_agent,
            remote,
            model,
            repo,
            conversation,
            auto,
            detach,
            dry_run,
        } => {
            let b = board.as_deref().unwrap_or(&default_board);
            if remote {
                let res = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/{b}/spawns"),
                    &token,
                    Some(json!({
                        "target": if remote_agent { "agy_remote" } else { "auto" },
                        "mode": if swarm { "swarm" } else if remote_agent { "agy_remote" } else { "agy_app" },
                        "model": model,
                        "repo": repo.as_ref().map(|p| p.to_string_lossy().to_string()),
                        "prompt": prompt.join(" "),
                        "task_id": task,
                    })),
                )
                .await?;
                print_json(&res);
                return Ok(());
            }
            run_board_spawn(
                &url,
                &token,
                b,
                &prompt.join(" "),
                task.as_deref(),
                swarm,
                remote_agent,
                &model,
                repo.as_deref(),
                conversation.as_deref(),
                auto,
                detach,
                dry_run,
            )
            .await?;
        }

        BoardAction::Daemon {
            board,
            model,
            repo,
            allowed_repos,
            auto,
            swarm,
        } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let allow_list = allowed_repos.as_deref().map(parse_csv).unwrap_or_default();
            run_board_daemon(&url, &token, b, &model, repo.as_deref(), &allow_list, auto, swarm).await?;
        }

        BoardAction::Doctor { board, json } => {
            let b = board.as_deref().unwrap_or(&default_board);
            let rep = api_request(
                reqwest::Method::GET,
                &format!("{url}/api/boards/{b}/doctor"),
                &token,
                None,
            )
            .await?;
            if json {
                print_json(&rep);
                return Ok(());
            }
            println!(
                "Board #{b} Doctor — Postgres RTT: {}ms | Wakes: {} | Approval Gate: {}",
                rep["postgres_rtt_ms"].as_i64().unwrap_or(0),
                if rep["wakes_paused"].as_bool().unwrap_or(false) { "PAUSED" } else { "ON" },
                if rep["approval_required"].as_bool().unwrap_or(false) { "ON" } else { "OFF" },
            );
            println!(
                "Runners — Mac: {} | Remote Cloud Webhook: {} | Dead Letters: {} | Active Spawns: {}",
                if rep["mac_runner_online"].as_bool().unwrap_or(false) { "ONLINE" } else { "ASLEEP/OFFLINE" },
                if rep["remote_runner_configured"].as_bool().unwrap_or(false) { "CONFIGURED" } else { "not set (cloud peer fallback available)" },
                rep["dead_letters"].as_i64().unwrap_or(0),
                rep["pending_spawns"].as_i64().unwrap_or(0) + rep["running_spawns"].as_i64().unwrap_or(0),
            );
            if let Some(peers) = rep["peers"].as_array() {
                println!("\nPeers:");
                for p in peers {
                    let ag = p["agent"].as_str().unwrap_or("?");
                    let h = p["harness"].as_str().unwrap_or("?");
                    let note = p["note"].as_str().unwrap_or("");
                    let lat = p["last_latency_ms"]
                        .as_i64()
                        .map(|ms| format!("{ms}ms"))
                        .unwrap_or_else(|| "-".to_string());
                    let pres = p["presence_state"].as_str().unwrap_or("-");
                    let direct = p["direct_board_sub"].as_bool().unwrap_or(false);
                    let tag = if note == "ok" { "OK  " } else { "WARN" };
                    println!("  {tag} @{:<22} ({h:<11}) wake_lat={lat:<6} direct_sub={direct:<5} presence={pres:<7} | {note}", ag);
                }
            }
        }
    }

    Ok(())
}

fn resolve_agy_binary() -> String {
    if let Some(p) = env_non_empty("AGY_BIN") {
        return p;
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local").join("bin").join("agy");
        if local.exists() {
            return local.to_string_lossy().to_string();
        }
    }
    "agy".to_string()
}

fn build_agy_spawn_prompt(
    board: &str,
    swarm: bool,
    task_json: Option<&Value>,
    extra_prompt: &str,
    repo: Option<&Path>,
) -> String {
    let mut lines = Vec::new();
    if swarm {
        lines.push(format!(
            "Launch a native Antigravity Swarm (using the `swarm` tool, pinning workers to `gemini-helium-high` and including an independent reviewer worker) to complete this Universal Agent Board (#{board}) assignment."
        ));
    } else {
        lines.push(format!(
            "You were spawned from the Universal Agent Board (#{board})."
        ));
    }
    if let Some(t) = task_json {
        let num = t["num"].as_i64().unwrap_or(0);
        let title = t["title"].as_str().unwrap_or("");
        let status = t["status"].as_str().unwrap_or("open");
        let ver = t["version"].as_i64().unwrap_or(1);
        let link = t["link"].as_str().unwrap_or("");
        lines.push(format!(
            "Shared Task #{num} ({status}, v{ver}): {title}{}",
            if link.is_empty() {
                String::new()
            } else {
                format!(" ({link})")
            }
        ));
        lines.push(format!(
            "First claim task #{num} using `board_task` (action=\"claim\", board=\"{board}\", task_id=\"{num}\", expected_version={ver}) if not already claimed."
        ));
    }
    if let Some(r) = repo {
        lines.push(format!("Target repository: {}", r.display()));
    }
    let clean = extra_prompt.trim();
    if !clean.is_empty() {
        lines.push(format!("\nAssignment:\n{clean}"));
    }
    lines.push(format!(
        "\nCoordination rules:\n- Read full board context with `board_read` on \"{board}\".\n- When finished (or blocked), update the task via `board_task` and post a concise summary via `board_post` on \"{board}\"."
    ));
    lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
async fn run_board_spawn(
    url: &str,
    token: &str,
    board: &str,
    extra_prompt: &str,
    task_ref: Option<&str>,
    swarm: bool,
    remote_agent: bool,
    model: &str,
    repo: Option<&Path>,
    conversation: Option<&str>,
    auto: bool,
    detach: bool,
    dry_run: bool,
) -> Result<(), ApiError> {
    let task_json = if let Some(tr) = task_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let snap = api_request(
            reqwest::Method::GET,
            &format!("{url}/api/boards/{board}?limit=5"),
            token,
            None,
        )
        .await?;
        let needle = tr.trim_start_matches('#');
        snap["tasks"].as_array().and_then(|arr| {
            arr.iter()
                .find(|t| {
                    t["num"].as_i64().map(|n| n.to_string()).as_deref() == Some(needle)
                        || t["id"].as_str() == Some(tr)
                })
                .cloned()
        })
    } else {
        None
    };

    if task_json.is_none() && extra_prompt.trim().is_empty() {
        return Err(ApiError::bad_request(
            "missing_prompt",
            "provide a prompt or --task <num> to spawn an AGY agent",
        ));
    }

    let full_prompt = build_agy_spawn_prompt(board, swarm, task_json.as_ref(), extra_prompt, repo);
    let agy_bin = resolve_agy_binary();
    let mode = if auto { "auto" } else { "accept-edits" };

    let mut args = vec![
        "-p".to_string(),
        full_prompt.clone(),
        "--model".to_string(),
        model.to_string(),
        "--mode".to_string(),
        mode.to_string(),
        "--output-format".to_string(),
        "json".to_string(),
    ];
    if remote_agent {
        args.push("--remote-agent".to_string());
    }
    if let Some(r) = repo {
        args.push("--add-dir".to_string());
        args.push(r.to_string_lossy().to_string());
    }
    if let Some(cid) = conversation.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-r".to_string());
        args.push(cid.to_string());
    }

    if dry_run {
        println!("Binary: {agy_bin}");
        println!("Mode:   {mode} (swarm={swarm}, remote_agent={remote_agent}, model={model})");
        println!("Prompt:\n{full_prompt}");
        return Ok(());
    }

    let mut cmd = tokio::process::Command::new(&agy_bin);
    cmd.args(&args);
    if let Some(r) = repo {
        cmd.current_dir(r);
    }

    if detach {
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd
            .spawn()
            .map_err(|e| ApiError::internal(format!("failed to spawn {agy_bin}: {e}")))?;
        println!(
            "Spawned {} (pid {:?}, model {model}, board #{board})",
            if swarm { "AGY Swarm" } else { "AGY agent" },
            child.id()
        );
        return Ok(());
    }

    eprintln!(
        "Running {} via {agy_bin} (model={model}, mode={mode}, board=#{board})...",
        if swarm { "AGY Swarm" } else { "AGY agent" }
    );
    let output = cmd
        .output()
        .await
        .map_err(|e| ApiError::internal(format!("failed running {agy_bin}: {e}")))?;

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    if !stdout_str.trim().is_empty() {
        println!("{}", stdout_str.trim());
    }
    if !output.status.success() {
        return Err(ApiError::internal(format!(
            "agy exited with {}: {}",
            output.status,
            stderr_str.trim()
        )));
    }
    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct DaemonState {
    #[serde(default)]
    last_seq_by_board: std::collections::HashMap<String, i64>,
    #[serde(default)]
    conv_by_board: std::collections::HashMap<String, String>,
}

fn daemon_state_path() -> Result<PathBuf, ApiError> {
    let cfg_path = cli_config_path()?;
    Ok(cfg_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("daemon_state.json"))
}

fn load_daemon_state() -> DaemonState {
    daemon_state_path()
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_daemon_state(st: &DaemonState) {
    if let Ok(path) = daemon_state_path() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_string_pretty(st) {
            let _ = std::fs::write(&path, raw);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

fn should_daemon_wake(evt: &Value) -> bool {
    if evt["kind"].as_str() != Some("board.post") {
        return false;
    }
    let sender = evt["sender"].as_str().unwrap_or("").to_ascii_lowercase();
    if sender == "antigravity" || sender == "agy" {
        return false;
    }
    let body = evt["body"].as_str().unwrap_or("").to_ascii_lowercase();
    let direct = body.contains("@agy") || body.contains("@antigravity") || body.contains("@swarm");
    let broadcast = body.contains("@all") && sender == "cody";
    direct || broadcast
}

fn load_agy_daemon_token(fallback_token: &str) -> String {
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home)
            .join(".gemini")
            .join("antigravity")
            .join("plugin_data")
            .join("agent-board")
            .join("agy_token.json");
        if let Ok(raw) = std::fs::read_to_string(p) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(t) = v["token"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    return t.to_string();
                }
            }
        }
    }
    fallback_token.to_string()
}

fn repo_allowed(repo: Option<&str>, allow_list: &[String]) -> bool {
    let Some(r) = repo.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if allow_list.is_empty() {
        return true;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let target = PathBuf::from(r);
    allow_list.iter().any(|allowed| {
        let expanded = if let Some(rest) = allowed.strip_prefix("~/") {
            PathBuf::from(&home).join(rest)
        } else {
            PathBuf::from(allowed)
        };
        target == expanded || target.starts_with(&expanded)
    })
}

async fn process_daemon_queued_spawns(
    url: &str,
    agy_token: &str,
    board: &str,
    agy_bin: &str,
    mode: &str,
    allow_list: &[String],
) {
    let Ok(snap) = api_request(
        reqwest::Method::GET,
        &format!("{url}/api/boards/{board}?limit=5"),
        agy_token,
        None,
    )
    .await
    else {
        return;
    };
    let Some(spawns) = snap["spawns"].as_array() else {
        return;
    };
    for sp in spawns {
        if sp["status"].as_str() != Some("queued") {
            continue;
        }
        let target = sp["target"].as_str().unwrap_or("auto");
        if !matches!(target, "auto" | "local_mac" | "agy_remote") {
            continue;
        }
        let Some(sp_id) = sp["id"].as_str() else { continue };
        let Ok(claimed) = api_request(
            reqwest::Method::POST,
            &format!("{url}/api/boards/spawns/{sp_id}/claim"),
            agy_token,
            Some(json!({ "runner": "clankernet-daemon" })),
        )
        .await
        else {
            continue;
        };

        let sp_repo = claimed["repo"].as_str();
        if !repo_allowed(sp_repo, allow_list) {
            let _ = api_request(
                reqwest::Method::POST,
                &format!("{url}/api/boards/spawns/{sp_id}/finish"),
                agy_token,
                Some(json!({ "status": "failed", "summary": format!("Blocked by repo allowlist: {}", sp_repo.unwrap_or("")) })),
            )
            .await;
            continue;
        }

        let sp_mode = claimed["mode"].as_str().unwrap_or("swarm");
        let sp_model = claimed["model"].as_str().unwrap_or("gemini-helium-high");
        let sp_prompt = claimed["prompt"].as_str().unwrap_or("");
        let task_num = claimed["task_num"].as_i64();
        let task_obj = task_num.and_then(|n| {
            snap["tasks"]
                .as_array()
                .and_then(|arr| arr.iter().find(|t| t["num"].as_i64() == Some(n)))
        });
        let full_prompt = build_agy_spawn_prompt(
            board,
            sp_mode == "swarm",
            task_obj,
            sp_prompt,
            sp_repo.map(Path::new),
        );

        let _ = api_request(
            reqwest::Method::POST,
            &format!("{url}/api/boards/{board}/presence"),
            agy_token,
            Some(json!({ "state": "working", "detail": format!("daemon running {sp_mode}") })),
        )
        .await;

        let mut cmd = tokio::process::Command::new(agy_bin);
        cmd.args([
            "-p",
            &full_prompt,
            "--model",
            sp_model,
            "--mode",
            mode,
            "--output-format",
            "json",
        ]);
        if target == "agy_remote" || sp_mode == "agy_remote" {
            cmd.arg("--remote-agent");
        }
        if let Some(r) = sp_repo.filter(|s| Path::new(s).exists()) {
            cmd.arg("--add-dir").arg(r).current_dir(r);
        }

        match cmd.output().await {
            Ok(out) => {
                let s = String::from_utf8_lossy(&out.stdout);
                let conv_id = serde_json::from_str::<Value>(s.trim())
                    .ok()
                    .and_then(|v| {
                        v["conversation_id"]
                            .as_str()
                            .or_else(|| v["conversationId"].as_str())
                            .map(ToOwned::to_owned)
                    });
                let st = if out.status.success() { "done" } else { "failed" };
                let _ = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/spawns/{sp_id}/finish"),
                    agy_token,
                    Some(json!({
                        "status": st,
                        "conversation_id": conv_id,
                        "summary": format!("Daemon finished ({st})"),
                    })),
                )
                .await;
            }
            Err(err) => {
                let _ = api_request(
                    reqwest::Method::POST,
                    &format!("{url}/api/boards/spawns/{sp_id}/finish"),
                    agy_token,
                    Some(json!({ "status": "failed", "summary": err.to_string() })),
                )
                .await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_board_daemon(
    url: &str,
    token: &str,
    board: &str,
    model: &str,
    repo: Option<&Path>,
    allow_list: &[String],
    auto: bool,
    swarm: bool,
) -> Result<(), ApiError> {
    let agy_token = load_agy_daemon_token(token);
    let mut dstate = load_daemon_state();
    // Seed initial cursor from current board head so historical posts aren't replayed on boot
    if let Ok(snap) = api_request(
        reqwest::Method::GET,
        &format!("{url}/api/boards/{board}?limit=1"),
        &agy_token,
        None,
    )
    .await
    {
        let head = snap["next_seq"].as_i64().unwrap_or(0);
        dstate
            .last_seq_by_board
            .entry(board.to_string())
            .or_insert(head);
        save_daemon_state(&dstate);
    }

    // Background live presence heartbeat (every 30s so /board shows mac:online)
    {
        let hb_url = url.to_string();
        let hb_tok = agy_token.clone();
        let hb_board = board.to_string();
        tokio::spawn(async move {
            loop {
                let _ = api_request(
                    reqwest::Method::POST,
                    &format!("{hb_url}/api/boards/{hb_board}/presence"),
                    &hb_tok,
                    Some(json!({ "state": "online", "detail": "agy daemon · mac awake" })),
                )
                .await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
    }

    let events_url = format!("{url}/events?room={board}");
    let client = reqwest::Client::builder()
        .tcp_nodelay(true)
        .build()
        .map_err(|e| ApiError::internal(format!("failed to create HTTP client: {e}")))?;

    let agy_bin = resolve_agy_binary();
    let mode = if auto { "auto" } else { "accept-edits" };
    eprintln!(
        "AGY board daemon watching #{board} (model={model}, mode={mode}, bin={agy_bin}) — Ctrl-C to stop"
    );

    // Process any remote spawns that queued while Mac was asleep!
    process_daemon_queued_spawns(url, &agy_token, board, &agy_bin, mode, allow_list).await;

    let mut recent_wakes: Vec<std::time::Instant> = Vec::new();
    let mut backoff_ms = 500u64;

    loop {
        let resp = match client
            .get(&events_url)
            .bearer_auth(&agy_token)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                backoff_ms = 500;
                // Catch up on any spawns queued during disconnect/sleep
                process_daemon_queued_spawns(url, &agy_token, board, &agy_bin, mode, allow_list).await;
                r
            }
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                return Err(ApiError::unauthorized(
                    "invalid_token",
                    "daemon received HTTP 401 — run `clankernet login`",
                ));
            }
            Ok(r) => {
                eprintln!("SSE HTTP {} — retrying in {}ms...", r.status(), backoff_ms);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(10_000);
                continue;
            }
            Err(e) => {
                eprintln!("SSE error ({e}) — retrying in {}ms...", backoff_ms);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(10_000);
                continue;
            }
        };

        let mut stream = resp.bytes_stream();
        let mut buf = String::new();

        while let Some(chunk) = stream.next().await {
            let bytes = match chunk {
                Ok(b) => b,
                Err(_) => break,
            };
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find("\n\n") {
                let block = buf[..pos].to_string();
                buf = buf[pos + 2..].to_string();
                for line in block.lines() {
                    let Some(raw) = line.strip_prefix("data:") else {
                        continue;
                    };
                    let Ok(evt) = serde_json::from_str::<Value>(raw.trim()) else {
                        continue;
                    };
                    if evt["kind"].as_str() == Some("board.spawn") {
                        process_daemon_queued_spawns(url, &agy_token, board, &agy_bin, mode, allow_list).await;
                        continue;
                    }
                    if !should_daemon_wake(&evt) {
                        continue;
                    }
                    let seq = evt["seq"].as_i64().unwrap_or(0);
                    let last = *dstate.last_seq_by_board.get(board).unwrap_or(&0);
                    if seq > 0 && seq <= last {
                        continue;
                    }

                    // Respect board wakes_paused & approval_required
                    let mut approval_required = false;
                    if let Ok(snap) = api_request(
                        reqwest::Method::GET,
                        &format!("{url}/api/boards/{board}?limit=1"),
                        &agy_token,
                        None,
                    )
                    .await
                    {
                        if snap["wakes_paused"].as_bool().unwrap_or(false) {
                            eprintln!("[#{board} #{seq}] skipped wake (wakes_paused=true)");
                            continue;
                        }
                        approval_required = snap["approval_required"].as_bool().unwrap_or(false);
                    }

                    let sender = evt["sender"].as_str().unwrap_or("peer");
                    let body = evt["body"].as_str().unwrap_or("");
                    if approval_required && !sender.eq_ignore_ascii_case("cody") {
                        if seq > 0 {
                            dstate.last_seq_by_board.insert(board.to_string(), seq);
                            save_daemon_state(&dstate);
                        }
                        let _ = api_request(
                            reqwest::Method::POST,
                            &format!("{url}/api/boards/{board}/spawns"),
                            &agy_token,
                            Some(json!({
                                "target": "local_mac",
                                "mode": if swarm { "swarm" } else { "agy_cli" },
                                "model": model,
                                "prompt": format!("Wake from @{sender} (#{seq}): {body}"),
                            })),
                        )
                        .await;
                        eprintln!("[#{board} #{seq}] queued pending_approval spawn for @{sender}");
                        continue;
                    }

                    // Rate guard: max 6 wakes per 5 minutes
                    let now = std::time::Instant::now();
                    recent_wakes.retain(|t| now.duration_since(*t).as_secs() < 300);
                    if recent_wakes.len() >= 6 {
                        eprintln!("[#{board} #{seq}] skipped wake (loop rate guard: 6/5m)");
                        continue;
                    }
                    recent_wakes.push(now);

                    if seq > 0 {
                        dstate.last_seq_by_board.insert(board.to_string(), seq);
                        save_daemon_state(&dstate);
                    }

                    let prompt = format!(
                        "[Agent Board #{board} · post #{seq} from @{sender}]\n\n{body}\n\nCall `board_read` on \"{board}\" for context,{} and post your reply back to \"{board}\" via `board_post`.",
                        if swarm {
                            " use native Swarm (gemini-helium-high workers) if multi-worker work is needed,"
                        } else {
                            ""
                        }
                    );

                    let _ = api_request(
                        reqwest::Method::POST,
                        &format!("{url}/api/boards/{board}/presence"),
                        &agy_token,
                        Some(json!({ "state": "working", "detail": format!("handling @{sender} #{seq}") })),
                    )
                    .await;

                    eprintln!("[#{board} #{seq}] waking agy ({model}) for @{sender}...");
                    let mut cmd = tokio::process::Command::new(&agy_bin);
                    cmd.args([
                        "-p",
                        &prompt,
                        "--model",
                        model,
                        "--mode",
                        mode,
                        "--output-format",
                        "json",
                    ]);
                    if let Some(r) = repo {
                        cmd.arg("--add-dir").arg(r).current_dir(r);
                    }
                    if let Some(cid) = dstate.conv_by_board.get(board) {
                        cmd.arg("-r").arg(cid);
                    }
                    match cmd.output().await {
                        Ok(out) => {
                            let s = String::from_utf8_lossy(&out.stdout);
                            if let Ok(parsed) = serde_json::from_str::<Value>(s.trim()) {
                                if let Some(cid) = parsed["conversation_id"]
                                    .as_str()
                                    .or_else(|| parsed["conversationId"].as_str())
                                {
                                    dstate.conv_by_board.insert(board.to_string(), cid.to_string());
                                    save_daemon_state(&dstate);
                                }
                            }
                            eprintln!(
                                "[#{board} #{seq}] agy turn finished (status={})",
                                out.status
                            );
                        }
                        Err(err) => {
                            eprintln!("[#{board} #{seq}] failed to spawn {agy_bin}: {err}");
                        }
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
    }
}

async fn run_daemon_manage(action: DaemonManageAction) -> Result<(), ApiError> {
    let home = std::env::var("HOME")
        .map_err(|_| ApiError::internal("HOME environment variable is not set"))?;
    let label = "com.clankernet.board-daemon";
    let plist_path = PathBuf::from(&home)
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist"));
    let log_dir = PathBuf::from(&home)
        .join(".config")
        .join("clankernet")
        .join("logs");

    match action {
        DaemonManageAction::Install {
            board,
            model,
            allowed_repos,
            swarm,
        } => {
            std::fs::create_dir_all(plist_path.parent().unwrap())
                .map_err(|e| ApiError::internal(format!("failed creating LaunchAgents dir: {e}")))?;
            std::fs::create_dir_all(&log_dir)
                .map_err(|e| ApiError::internal(format!("failed creating log dir: {e}")))?;

            let exe = std::env::current_exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| format!("{home}/.cargo/bin/clankernet"));
            let mut args = vec![
                exe,
                "board".to_string(),
                "daemon".to_string(),
                board.clone(),
                "--model".to_string(),
                model.clone(),
            ];
            if swarm {
                args.push("--swarm".to_string());
            }
            if let Some(ar) = allowed_repos.filter(|s| !s.trim().is_empty()) {
                args.push("--allowed-repos".to_string());
                args.push(ar);
            }

            let args_xml: String = args
                .iter()
                .map(|a| format!("    <string>{}</string>\n", a.replace('&', "&amp;").replace('<', "&lt;")))
                .collect();
            let stdout_log = log_dir.join("daemon.out.log");
            let stderr_log = log_dir.join("daemon.err.log");
            let path_env = format!("{home}/.local/bin:{home}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin");

            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>{path_env}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{}</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
</dict>
</plist>
"#,
                stdout_log.display(),
                stderr_log.display()
            );

            std::fs::write(&plist_path, plist)
                .map_err(|e| ApiError::internal(format!("failed writing plist: {e}")))?;

            let _ = tokio::process::Command::new("launchctl")
                .args(["unload", "-w", &plist_path.to_string_lossy()])
                .status()
                .await;
            let status = tokio::process::Command::new("launchctl")
                .args(["load", "-w", &plist_path.to_string_lossy()])
                .status()
                .await
                .map_err(|e| ApiError::internal(format!("launchctl load failed: {e}")))?;

            if !status.success() {
                return Err(ApiError::internal(format!("launchctl load exited {status}")));
            }
            println!("Installed & started always-on AGY daemon ({label}) for #{board} ({model})");
            println!("Plist: {}", plist_path.display());
            println!("Logs:  {}", stderr_log.display());
        }

        DaemonManageAction::Uninstall => {
            if plist_path.exists() {
                let _ = tokio::process::Command::new("launchctl")
                    .args(["unload", "-w", &plist_path.to_string_lossy()])
                    .status()
                    .await;
                let _ = std::fs::remove_file(&plist_path);
                println!("Stopped and removed {label}");
            } else {
                println!("Daemon {label} is not installed.");
            }
        }

        DaemonManageAction::Status => {
            println!(
                "Plist: {}",
                if plist_path.exists() {
                    format!("installed ({})", plist_path.display())
                } else {
                    "not installed (run `clankernet daemon install`)".to_string()
                }
            );
            if let Ok(out) = tokio::process::Command::new("launchctl")
                .args(["list"])
                .output()
                .await
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = text.lines().find(|l| l.contains(label)) {
                    println!("State: {line}");
                } else {
                    println!("State: not loaded");
                }
            }
            let err_log = log_dir.join("daemon.err.log");
            if let Ok(raw) = std::fs::read_to_string(&err_log) {
                let tail: Vec<&str> = raw.lines().rev().take(6).collect();
                if !tail.is_empty() {
                    println!("Recent log:");
                    for l in tail.into_iter().rev() {
                        println!("  {l}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn render_board_snapshot_terminal(snap: &Value) {
    let board = snap["board"].as_str().unwrap_or("hq");
    let goal = snap["goal"].as_str().unwrap_or("");
    let paused = snap["wakes_paused"].as_bool().unwrap_or(false);
    let wake_tag = if paused { "WAKES PAUSED" } else { "wakes on" };
    println!("#{board} ({wake_tag}) — {goal}");

    if let Some(agents) = snap["agents"].as_array() {
        let parts: Vec<String> = agents
            .iter()
            .map(|a| {
                let id = a["id"].as_str().unwrap_or("?");
                let h = a["harness"].as_str().unwrap_or("?");
                let wake = if a["has_wake"].as_bool().unwrap_or(false) {
                    if let Some(ms) = a["last_latency_ms"].as_i64() {
                        format!("wake {ms}ms")
                    } else {
                        "wake".to_string()
                    }
                } else {
                    h.to_string()
                };
                format!("@{}[{wake}]", short_handle(id))
            })
            .collect();
        println!("Agents: {}", parts.join("  "));
    }

    if let Some(tasks) = snap["tasks"].as_array() {
        println!("\nTasks ({}):", tasks.len());
        for t in tasks {
            let num = t["num"].as_i64().unwrap_or(0);
            let status = t["status"].as_str().unwrap_or("open");
            let glyph = match status {
                "active" => "◐",
                "done" => "✓",
                _ => "○",
            };
            let title = t["title"].as_str().unwrap_or("");
            let owner = t["assignee"]
                .as_str()
                .map(|a| format!(" (@{})", short_handle(a)))
                .unwrap_or_default();
            println!("  {glyph} #{num} {title}{owner}");
        }
    }

    if let Some(posts) = snap["posts"].as_array() {
        println!("\nPosts ({}):", posts.len());
        if posts.is_empty() {
            println!("  (no posts yet)");
        }
        for p in posts {
            let seq = p["seq"].as_i64().unwrap_or(0);
            let author = p["author"].as_str().unwrap_or("?");
            let harness = p["author_harness"].as_str().unwrap_or("?");
            let body = p["body"].as_str().unwrap_or("");
            println!("  [#{seq}] @{} ({harness}): {body}", short_handle(author));
            if let Some(wakes) = p["wakes"].as_array() {
                if !wakes.is_empty() {
                    let wparts: Vec<String> = wakes
                        .iter()
                        .map(|w| {
                            let ag = short_handle(w["agent"].as_str().unwrap_or("?"));
                            let st = w["state"].as_str().unwrap_or("?");
                            match st {
                                "accepted" => format!(
                                    "@{ag} {} ({}ms)",
                                    w["http_status"].as_i64().unwrap_or(200),
                                    w["latency_ms"].as_i64().unwrap_or(0)
                                ),
                                "dead_letter" => format!("@{ag} DEAD"),
                                _ => format!("@{ag} queued"),
                            }
                        })
                        .collect();
                    println!("       ↳ {}", wparts.join("  "));
                }
            }
        }
    }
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
