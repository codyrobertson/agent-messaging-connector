use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU16, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose, Engine as _};
use clankernet::{
    crypto::{
        fresh_token, now_secs, pkce_s256, sha256_hex, STATELESS_TOKEN_PREFIX,
    },
    relay::Relay,
    server::build_router,
    types::ServerConfig,
    webhooks,
};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const TEST_PUBLIC_URL: &str = "https://relay.example.test";
const TEST_ADMIN_TOKEN: &str = "super-secret-admin-token-for-v3-tests";
const TEST_MASTER_KEY: &str = "test-master-key-for-aes-256-gcm-encryption";

/// Creates an isolated Postgres database per test using `TEST_POSTGRES_ADMIN_URL`
/// (defaulting to `postgres://postgres:test@127.0.0.1:55432/postgres`).
async fn fresh_test_database_url() -> String {
    let admin_url = std::env::var("TEST_POSTGRES_ADMIN_URL")
        .unwrap_or_else(|_| "postgres://postgres:test@127.0.0.1:55432/postgres".to_string());
    let db_name = format!(
        "clankernet_test_{}",
        fresh_token()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(16)
            .collect::<String>()
            .to_ascii_lowercase()
    );

    let admin_pool = PgPool::connect(&admin_url)
        .await
        .expect("connect to local test Postgres (set TEST_POSTGRES_ADMIN_URL)");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&admin_pool)
        .await
        .expect("create isolated test database");
    admin_pool.close().await;

    let mut parsed = Url::parse(&admin_url).expect("valid TEST_POSTGRES_ADMIN_URL");
    parsed.set_path(&format!("/{db_name}"));
    parsed.to_string()
}

fn test_config(
    database_url: String,
    sqlite_path: Option<std::path::PathBuf>,
    development: bool,
    signing_secret: Option<&str>,
) -> ServerConfig {
    ServerConfig {
        public_url: if development {
            "http://127.0.0.1:8080".to_string()
        } else {
            TEST_PUBLIC_URL.to_string()
        },
        database_url,
        sqlite_path,
        bind_addr: "127.0.0.1:0".to_string(),
        development,
        admin_hash: Some(sha256_hex(TEST_ADMIN_TOKEN)),
        signing_secret: signing_secret.map(ToOwned::to_owned),
        master_key: Some(TEST_MASTER_KEY.to_string()),
        alert_webhook_url: None,
    }
}

async fn open_test_relay(development: bool) -> (Relay, Router, String) {
    let db_url = fresh_test_database_url().await;
    let relay = Relay::open(test_config(
        db_url.clone(),
        None,
        development,
        Some("shared-test-signing-secret"),
    ))
    .await
    .expect("open v3 Postgres relay");
    let app = build_router(relay.clone());
    (relay, app, db_url)
}

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = match body {
        Some(val) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&val).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let (status, headers, bytes) = send_req(app, req).await;
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, parsed)
}

async fn send_form(
    app: &Router,
    uri: &str,
    basic: Option<(&str, &str)>,
    pairs: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((user, pass)) = basic {
        let creds = general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        builder = builder.header(header::AUTHORIZATION, format!("Basic {creds}"));
    }
    let req = builder.body(Body::from(encoded)).unwrap();
    let (status, headers, bytes) = send_req(app, req).await;
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

async fn mcp_call(
    app: &Router,
    token: &str,
    tool: &str,
    args: Value,
) -> (StatusCode, Value, bool) {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": args
        }
    });
    let (status, _hdrs, resp) =
        send_json(app, Method::POST, "/mcp", Some(token), Some(payload)).await;
    let is_error = resp["result"]["isError"].as_bool().unwrap_or(true);
    let inner = if let Some(sc) = resp["result"].get("structuredContent") {
        sc.clone()
    } else if let Some(txt) = resp["result"]["content"][0]["text"].as_str() {
        serde_json::from_str(txt).unwrap_or_else(|_| Value::String(txt.to_string()))
    } else {
        resp
    };
    (status, inner, is_error)
}

fn extract_hidden_request_token(html: &str) -> String {
    let marker = r#"name="request" value=""#;
    let start = html
        .find(marker)
        .expect("authorize page must contain hidden request token")
        + marker.len();
    let end = html[start..]
        .find('"')
        .expect("hidden request input closing quote");
    html[start..start + end].to_string()
}

fn query_map(url_str: &str) -> HashMap<String, String> {
    let parsed = Url::parse(url_str).expect("valid redirect URL");
    parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

// =============================================================================
// 1. CRITICAL: Zero-Downtime SQLite (v1/v2 Live Railway) -> Postgres Migration
// =============================================================================

#[tokio::test]
async fn legacy_sqlite_migration_to_postgres_preserves_tokens_encrypts_secrets_and_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let sqlite_path = dir.path().join("relay.sqlite3");
    let marker_path = dir.path().join("grok-isolated-v1");
    std::fs::write(&marker_path, TEST_PUBLIC_URL).unwrap();

    let tb3_client_id = "grok-legacy-tb3-client-id-abc123";
    let tb3_redirect = "https://grok.com/mcp/oauth/callback";
    let tb3_grant_id = "legacy-grant-tb3-001";
    let tb3_access = "legacy-tb3-live-access-token-xyz";
    let tb3_refresh = "legacy-tb3-live-refresh-token-uvw";
    let existing_msg_id = "legacy-msg-0001";
    let existing_sub_id = "legacy-sub-0001";
    let webhook_secret_plain = "crsr_super_secret_wake_key_do_not_store_plaintext";
    let now = now_secs();

    // Build exact legacy SQLite database
    {
        let conn = Connection::open(&sqlite_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS paused_rooms(room TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, agent TEXT, scopes TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS codes(hash TEXT PRIMARY KEY, agent TEXT, payload TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, agent TEXT, scopes TEXT, client TEXT, revoked INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, grant_id TEXT REFERENCES grants(id), kind TEXT, expires REAL, used INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS sends(agent TEXT, idem TEXT, fingerprint TEXT, result TEXT, PRIMARY KEY(agent,idem));
            CREATE TABLE IF NOT EXISTS messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, room TEXT, sender TEXT, recipient TEXT, body TEXT, created REAL, ack REAL);
            CREATE TABLE IF NOT EXISTS subscriptions(id TEXT PRIMARY KEY, grant_id TEXT REFERENCES grants(id), agent TEXT, room TEXT, url TEXT, secret TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, subscription TEXT REFERENCES subscriptions(id), message TEXT REFERENCES messages(id), attempts INTEGER DEFAULT 0, due REAL, lease TEXT, leased_until REAL DEFAULT 0, state TEXT DEFAULT 'queued', accepted REAL);
            CREATE TABLE IF NOT EXISTS callback_checks(id TEXT PRIMARY KEY, verified REAL);
            CREATE TABLE IF NOT EXISTS rotating_keys(subscription TEXT PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE, secret TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS grok_clients(id TEXT PRIMARY KEY, redirect TEXT NOT NULL UNIQUE);
            "#,
        )
        .unwrap();

        conn.execute(
            "INSERT INTO grok_clients(id, redirect) VALUES(?1, ?2)",
            params![tb3_client_id, tb3_redirect],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO grants(id, agent, scopes, client, revoked) VALUES(?1, ?2, ?3, ?4, 0)",
            params![
                tb3_grant_id,
                "theobert-matthews-iii",
                r#"["events:subscribe","messages:read","messages:send"]"#,
                tb3_client_id
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'access', ?3, 0)",
            params![sha256_hex(tb3_access), tb3_grant_id, now + 3600.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO tokens(hash, grant_id, kind, expires, used) VALUES(?1, ?2, 'refresh', ?3, 0)",
            params![sha256_hex(tb3_refresh), tb3_grant_id, now + 86400.0 * 30.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages(seq, id, room, sender, recipient, body, created, ack) \
             VALUES(42, ?1, 'clanker-theobert', 'clanker', 'theobert-matthews-iii', 'Welcome to v3!', ?2, NULL)",
            params![existing_msg_id, now - 60.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret, expires) \
             VALUES(?1, ?2, 'theobert-matthews-iii', 'clanker-theobert', 'https://api2.cursor.sh/automations/webhook/test', ?3, ?4)",
            params![existing_sub_id, tb3_grant_id, webhook_secret_plain, now + 86400.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO callback_checks(id, verified) VALUES(?1, ?2)",
            params![existing_sub_id, now - 30.0],
        )
        .unwrap();
    }

    let db_url = fresh_test_database_url().await;
    let cfg = test_config(db_url.clone(), Some(sqlite_path.clone()), false, Some("sig-secret"));

    // Boot twice to verify idempotency
    let _first = Relay::open(cfg.clone()).await.expect("first v3 boot with SQLite migration");
    let relay = Relay::open(cfg).await.expect("second idempotent v3 boot");

    // 1. Existing v2 opaque access token STILL authenticates with zero re-enrollment!
    let tb3_grant = relay
        .authenticate(tb3_access, Some("messages:read"))
        .await
        .expect("TB3 legacy opaque token must still authenticate");
    assert_eq!(tb3_grant.agent, "theobert-matthews-iii");
    assert_eq!(tb3_grant.agent_name, "TB3");

    // 2. Webhook secret in Postgres MUST be encrypted at rest (`enc:v1:...`), NEVER plaintext!
    let stored_secret: String =
        sqlx::query_scalar("SELECT secret_enc FROM subscriptions WHERE id = $1")
            .bind(existing_sub_id)
            .fetch_one(relay.pool())
            .await
            .unwrap();
    assert!(
        stored_secret.starts_with("enc:v1:"),
        "webhook secret must be AES-256-GCM encrypted at rest, got: {stored_secret}"
    );
    assert!(!stored_secret.contains(webhook_secret_plain));

    // And admin_state MUST NEVER leak any secret!
    let admin = relay.admin_state().await.unwrap();
    let admin_str = admin.to_string();
    assert!(!admin_str.contains(webhook_secret_plain));
    assert!(!admin_str.contains("enc:v1:"));

    // 3. Migrated message preserved at seq=42, and new message gets seq > 42!
    let inbox = relay
        .inbox(&tb3_grant, "clanker-theobert", true, 0, 50, false, false)
        .await
        .unwrap();
    assert_eq!(inbox.messages.len(), 1);
    assert_eq!(inbox.messages[0].seq, 42);
    assert_eq!(inbox.messages[0].message_id, existing_msg_id);
    assert!(inbox.messages[0].read_at.is_some());

    let sent = relay
        .send(
            &tb3_grant,
            "clanker-theobert",
            "Reply on Postgres!",
            None,
            false,
            None,
            Some(existing_msg_id),
            None,
        )
        .await
        .unwrap();
    assert!(sent.messages[0].seq > 42);
    assert_eq!(sent.acked_reply_to, Some(true));

    // 4. Rotating TB3's legacy refresh token upgrades TB3 to a stateless `cn3.` access token!
    let rotated = relay
        .rotate_refresh_token(tb3_refresh, tb3_client_id)
        .await
        .unwrap();
    let new_access = rotated["access_token"].as_str().unwrap();
    assert!(
        new_access.starts_with(STATELESS_TOKEN_PREFIX),
        "rotated access token should be stateless cn3. token"
    );
    let authed = relay
        .authenticate(new_access, Some("messages:send"))
        .await
        .unwrap();
    assert_eq!(authed.agent, "theobert-matthews-iii");
}

// =============================================================================
// 2. Stateless Signed Tokens + Instant Cross-Replica Revocation via LISTEN
// =============================================================================

#[tokio::test]
async fn stateless_tokens_and_instant_cross_replica_revocation() {
    let db_url = fresh_test_database_url().await;
    let relay_a = Relay::open(test_config(
        db_url.clone(),
        None,
        false,
        Some("multi-replica-secret"),
    ))
    .await
    .unwrap();
    let relay_b = Relay::open(test_config(
        db_url.clone(),
        None,
        false,
        Some("multi-replica-secret"),
    ))
    .await
    .unwrap();

    // Start Postgres LISTEN on replica B
    let listener_b = webhooks::spawn_pg_listener(relay_b.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;

    relay_a
        .create_room("ops", Some("Ops"), &["alice".into(), "bob".into()], &[])
        .await
        .unwrap();

    let tok_resp = relay_a
        .create_direct_token("alice", None, 3600, "cli")
        .await
        .unwrap();
    let alice_tok = tok_resp["access_token"].as_str().unwrap().to_string();
    assert!(alice_tok.starts_with(STATELESS_TOKEN_PREFIX));
    assert_eq!(tok_resp["stateless"], true);

    // Authenticates on replica B with 0 DB reads
    let grant_b = relay_b.authenticate(&alice_tok, Some("messages:send")).await.unwrap();
    assert_eq!(grant_b.agent, "alice");

    // Tampered token rejected
    let mut tampered = alice_tok.clone();
    tampered.push('x');
    assert!(relay_b.authenticate(&tampered, None).await.is_err());

    // Revoke alice on replica A -> instant epoch bump + NOTIFY clankernet_revoke -> replica B rejects!
    relay_a.revoke_agent("alice").await.unwrap();
    assert!(relay_a.authenticate(&alice_tok, None).await.is_err());

    let mut rejected_on_b = false;
    for _ in 0..20 {
        if relay_b.authenticate(&alice_tok, None).await.is_err() {
            rejected_on_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    listener_b.abort();
    assert!(
        rejected_on_b,
        "replica B must reject revoked stateless token via LISTEN clankernet_revoke"
    );
}

// =============================================================================
// 3. OAuth 2.1 Discovery, DCR, Stateless Authorize, PKCE & Replay Revocation
// =============================================================================

#[tokio::test]
async fn oauth_discovery_dcr_stateless_cross_replica_and_pkce_rotation() {
    let db_url = fresh_test_database_url().await;
    let relay_a = Relay::open(test_config(db_url.clone(), None, false, Some("oauth-sig")))
        .await
        .unwrap();
    let app_a = build_router(relay_a.clone());

    let relay_b = Relay::open(test_config(db_url.clone(), None, false, Some("oauth-sig")))
        .await
        .unwrap();
    let app_b = build_router(relay_b.clone());

    relay_a
        .create_room("ops", Some("Ops"), &["alice".into(), "bob".into()], &[])
        .await
        .unwrap();
    let invite = relay_a
        .create_invite("alice", None, 3600)
        .await
        .unwrap()["invitation"]
        .as_str()
        .unwrap()
        .to_string();

    // Discovery
    let (st, _, prm) = send_json(
        &app_a,
        Method::GET,
        "/.well-known/oauth-protected-resource/mcp",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prm["resource"], format!("{TEST_PUBLIC_URL}/mcp"));

    // DCR
    let (st, _, reg) = send_json(
        &app_a,
        Method::POST,
        "/oauth/register",
        None,
        Some(json!({
            "client_name": "V3 Test Client",
            "redirect_uris": ["https://client.example/cb"],
            "token_endpoint_auth_method": "none"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let client_id = reg["client_id"].as_str().unwrap().to_string();

    // Stateless authorize on A -> POST on B
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO0123456789";
    let challenge = pkce_s256(verifier);
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256"
    );
    let (st, hdrs, html_bytes) = send_req(
        &app_a,
        Request::builder().uri(&auth_uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hdrs.get(header::SET_COOKIE).is_none());
    let state_tok = extract_hidden_request_token(&String::from_utf8(html_bytes).unwrap());

    let (st, hdrs, _) = send_form(
        &app_b,
        "/oauth/authorize",
        None,
        &[("request", &state_tok), ("invitation", &invite)],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let q = query_map(hdrs.get(header::LOCATION).unwrap().to_str().unwrap());
    let code = q["code"].clone();

    // Exchange on A
    let (st, _, body) = send_form(
        &app_a,
        "/oauth/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &client_id),
            ("redirect_uri", "https://client.example/cb"),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "token exchange: {body}");
    let toks: Value = serde_json::from_str(&body).unwrap();
    let access1 = toks["access_token"].as_str().unwrap().to_string();
    let refresh1 = toks["refresh_token"].as_str().unwrap().to_string();
    assert!(access1.starts_with(STATELESS_TOKEN_PREFIX));

    // Rotate on B
    let (st, _, rot_body) = send_form(
        &app_b,
        "/oauth/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh1),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let toks2: Value = serde_json::from_str(&rot_body).unwrap();
    let access2 = toks2["access_token"].as_str().unwrap().to_string();
    assert!(relay_a.authenticate(&access2, None).await.is_ok());

    // Replay refresh1 -> revokes grant immediately!
    let (st, _, _) = send_form(
        &app_a,
        "/oauth/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh1),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(relay_a.authenticate(&access1, None).await.is_err());
    assert!(relay_a.authenticate(&access2, None).await.is_err());
}

// =============================================================================
// 4. Clean 3-Tool MCP Surface + Zero-Breakage Legacy Aliases + Receipts
// =============================================================================

#[tokio::test]
async fn mcp_v3_three_tools_legacy_aliases_and_delivery_receipts() {
    let (relay, app, _db_url) = open_test_relay(false).await;
    relay
        .create_room("pair", Some("Alice & Bob"), &["alice".into(), "bob".into()], &[])
        .await
        .unwrap();

    let alice = relay
        .create_direct_token("alice", None, 3600, "a")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob = relay
        .create_direct_token("bob", None, 3600, "b")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // tools/list advertises exactly the 3 clean v3 tools
    let (st, _, list_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&alice),
        Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tools: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tools,
        vec![
            "chat_send",
            "chat_read",
            "chat_status",
            "board_read",
            "board_post",
            "board_task"
        ]
    );

    // 1. Alice sends via `chat_send` (auto-infers room & recipient!)
    let (st, sent, is_err) = mcp_call(&app, &alice, "chat_send", json!({ "text": "Hello v3!" })).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err);
    let msg1 = sent["messages"][0]["message_id"].as_str().unwrap().to_string();

    // 2. Bob reads via `chat_read` (auto_ack=false still records read_at!)
    let (st, read_res, is_err) = mcp_call(&app, &bob, "chat_read", json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err);
    assert_eq!(read_res["messages"].as_array().unwrap().len(), 1);
    assert_eq!(read_res["messages"][0]["body"], "Hello v3!");
    assert!(read_res["messages"][0]["read_at"].is_number());
    assert_eq!(read_res["unread_remaining"], 1);

    // 3. Bob replies via `chat_send` with `reply_to` -> auto-acks & sets replied_at!
    let (st, reply_res, is_err) = mcp_call(
        &app,
        &bob,
        "chat_send",
        json!({ "text": "Got it!", "reply_to": msg1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err);
    assert_eq!(reply_res["acked_reply_to"], true);

    // 4. Alice inspects delivery receipt via `chat_status(message_id=...)`
    let (st, rcpt, is_err) = mcp_call(&app, &alice, "chat_status", json!({ "message_id": msg1 })).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err);
    assert!(rcpt["sent_at"].is_number());
    assert!(rcpt["read_at"].is_number());
    assert!(rcpt["acknowledged_at"].is_number());
    assert!(rcpt["replied_at"].is_number());

    // 5. Legacy v2/v1 aliases STILL work seamlessly (zero breakage!)
    for (tool, args) in [
        ("rooms", json!({})),
        ("agent_rooms", json!({})),
        ("send", json!({ "body": "Legacy send works" })),
        ("agent_send", json!({ "body": "Legacy agent_send works" })),
    ] {
        let (st, _, is_err) = mcp_call(&app, &alice, tool, args).await;
        assert_eq!(st, StatusCode::OK, "alias {tool}");
        assert!(!is_err, "alias {tool} must succeed");
    }
    let (st, legacy_inbox, is_err) = mcp_call(&app, &bob, "agent_inbox", json!({ "mark_read": true })).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err);
    assert_eq!(legacy_inbox["messages"].as_array().unwrap().len(), 2);
    assert_eq!(legacy_inbox["unread_remaining"], 0);
}

// =============================================================================
// 5. ChatGPT Native events/subscribe + Context-Rich Grok Bearer Webhooks + DLQ Replay
// =============================================================================

type ReceivedWebhooks = Arc<Mutex<Vec<(HashMap<String, String>, Value)>>>;

#[derive(Clone)]
struct MockWebhookState {
    mode_status: Arc<AtomicU16>,
    challenge_ok: Arc<AtomicU16>,
    received: ReceivedWebhooks,
}

async fn mock_webhook_handler(
    State(st): State<MockWebhookState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if body.get("type").and_then(Value::as_str) == Some("verification") {
        let challenge = body.get("challenge").and_then(Value::as_str).unwrap_or("");
        if st.challenge_ok.load(Ordering::SeqCst) == 1 {
            return (StatusCode::OK, Json(json!({ "challenge": challenge })));
        }
        return (StatusCode::OK, Json(json!({ "challenge": "wrong-nonce" })));
    }
    let mut hdr_map = HashMap::new();
    for (k, v) in headers.iter() {
        if let Ok(s) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    st.received.lock().unwrap().push((hdr_map, body));
    let code = StatusCode::from_u16(st.mode_status.load(Ordering::SeqCst)).unwrap_or(StatusCode::OK);
    (code, Json(json!({ "ok": code.is_success() })))
}

#[tokio::test]
async fn webhooks_chatgpt_strict_schema_grok_context_and_dead_letter_replay() {
    let (relay, app, _db_url) = open_test_relay(true).await;
    let disp = webhooks::spawn_dispatcher(relay.clone());

    let wh_state = MockWebhookState {
        mode_status: Arc::new(AtomicU16::new(200)),
        challenge_ok: Arc::new(AtomicU16::new(0)),
        received: Arc::new(Mutex::new(Vec::new())),
    };
    let wh_router = Router::new()
        .route("/hook", post(mock_webhook_handler))
        .with_state(wh_state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_port = listener.local_addr().unwrap().port();
    let wh_url = format!("http://127.0.0.1:{wh_port}/hook");
    let wh_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, wh_router).await;
    });

    relay
        .create_room(
            "clanker-theobert",
            Some("Clanker & TB3"),
            &["clanker".into(), "theobert-matthews-iii".into()],
            &[],
        )
        .await
        .unwrap();
    let clanker_tok = relay
        .create_direct_token("clanker", None, 3600, "c")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let tb3_tok = relay
        .create_direct_token("theobert-matthews-iii", None, 3600, "t")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. ChatGPT native events/subscribe rejects bad challenge with -32015
    let (st, _, bad_sub) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&clanker_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "events/subscribe",
            "params": {
                "name": "message.created",
                "webhook": { "url": wh_url, "signingSecret": "whsec_dGVzdHNlY3JldGtleQ==" }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bad_sub["error"]["code"], -32015);

    // Enable valid challenge -> events/subscribe succeeds!
    wh_state.challenge_ok.store(1, Ordering::SeqCst);
    let (st, _, good_sub) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&clanker_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "events/subscribe",
            "params": {
                "name": "message.created",
                "webhook": { "url": wh_url, "signingSecret": "whsec_dGVzdHNlY3JldGtleQ==" }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(good_sub["result"]["subscriptionId"].is_string());

    // TB3 sends to Clanker -> Clanker gets strict ChatGPT `standard` payload ({message_id, room, sender, seq})
    let (_, _, is_err) = mcp_call(&app, &tb3_tok, "chat_send", json!({ "text": "Ping Clanker!" })).await;
    assert!(!is_err);

    let mut got_std = None;
    for _ in 0..40 {
        if let Some(item) = wh_state.received.lock().unwrap().first().cloned() {
            got_std = Some(item);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (std_hdrs, std_body) = got_std.expect("standard ChatGPT webhook must fire");
    assert!(std_hdrs.contains_key("webhook-signature"));
    let data_obj = std_body["data"].as_object().unwrap();
    assert_eq!(data_obj.len(), 4, "standard payloadSchema must strictly have 4 keys");
    assert!(data_obj.get("body").is_none());

    // 2. Configure TB3 bearer webhook -> Clanker replies -> TB3 gets inline body + recent_context!
    wh_state.received.lock().unwrap().clear();
    relay
        .set_agent_webhook(
            "theobert-matthews-iii",
            "clanker-theobert",
            &wh_url,
            "crsr_tb3_bearer_secret",
            "bearer",
        )
        .await
        .unwrap();

    let (_, _, is_err) = mcp_call(&app, &clanker_tok, "chat_send", json!({ "text": "Hey TB3 with context!" })).await;
    assert!(!is_err);

    let mut got_bearer = None;
    for _ in 0..40 {
        if let Some(item) = wh_state.received.lock().unwrap().first().cloned() {
            got_bearer = Some(item);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (b_hdrs, b_body) = got_bearer.expect("bearer TB3 webhook must fire");
    assert_eq!(
        b_hdrs.get("authorization").map(String::as_str),
        Some("Bearer crsr_tb3_bearer_secret")
    );
    assert_eq!(b_body["data"]["body"], "Hey TB3 with context!");
    assert!(
        b_body["data"]["recent_context"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "bearer wake should carry recent_context"
    );

    // 3. Dead-letter queue + 1-click replay!
    wh_state.received.lock().unwrap().clear();
    wh_state.mode_status.store(410, Ordering::SeqCst); // permanent 4xx -> dead_letter!

    let (_, _, is_err) = mcp_call(&app, &clanker_tok, "chat_send", json!({ "text": "Trigger dead letter" })).await;
    assert!(!is_err);

    let mut dl_id = None;
    for _ in 0..40 {
        let dls = relay.list_dead_letters(10).await.unwrap();
        if let Some(first) = dls.first() {
            dl_id = Some(first.id.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let dl_id = dl_id.expect("410 webhook failure must move to dead_letter");

    // Fix endpoint to 200 and replay via Admin API!
    wh_state.received.lock().unwrap().clear();
    wh_state.mode_status.store(200, Ordering::SeqCst);
    let (st, _, replay_resp) = send_json(
        &app,
        Method::POST,
        &format!("/admin/api/dead-letters/{dl_id}/replay"),
        Some(TEST_ADMIN_TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(replay_resp["ok"], true);

    let mut replayed_ok = false;
    for _ in 0..40 {
        if !wh_state.received.lock().unwrap().is_empty() {
            replayed_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(replayed_ok, "replayed dead-letter delivery must succeed");

    disp.abort();
    wh_srv.abort();
}

// =============================================================================
// 6. Concurrent Multi-Replica `FOR UPDATE SKIP LOCKED` Claiming (Zero Doubles)
// =============================================================================

#[tokio::test]
async fn concurrent_skip_locked_claims_never_double_deliver() {
    let db_url = fresh_test_database_url().await;
    let relay_a = Relay::open(test_config(db_url.clone(), None, true, Some("sk-sig")))
        .await
        .unwrap();
    let relay_b = Relay::open(test_config(db_url.clone(), None, true, Some("sk-sig")))
        .await
        .unwrap();

    relay_a
        .create_room("r", None, &["alice".into(), "bob".into()], &[])
        .await
        .unwrap();
    let alice = relay_a
        .create_direct_token("alice", None, 3600, "a")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let _bob = relay_a
        .create_direct_token("bob", None, 3600, "b")
        .await
        .unwrap();
    relay_a
        .set_agent_webhook("bob", "r", "http://127.0.0.1:9999/hook", "sec", "bearer")
        .await
        .unwrap();

    let grant_a = relay_a.authenticate(&alice, None).await.unwrap();
    for i in 0..10 {
        relay_a
            .send(&grant_a, "r", &format!("msg {i}"), None, false, None, None, None)
            .await
            .unwrap();
    }

    // Spawn 16 concurrent claimers across both replicas — each of the 10 deliveries must be claimed ONCE.
    let claimed_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let claimed_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..16 {
        let r = if i % 2 == 0 {
            relay_a.clone()
        } else {
            relay_b.clone()
        };
        let ids = Arc::clone(&claimed_ids);
        let cnt = Arc::clone(&claimed_count);
        handles.push(tokio::spawn(async move {
            while let Ok(Some(del)) = r.claim_next_delivery().await {
                ids.lock().unwrap().push(del.id);
                cnt.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    let mut all = claimed_ids.lock().unwrap().clone();
    assert_eq!(all.len(), 10, "expected exactly 10 claims across concurrent replicas");
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 10, "FOR UPDATE SKIP LOCKED must guarantee zero duplicate claims");
}

// =============================================================================
// 7. Live SSE Wake Stream (`GET /events`)
// =============================================================================

#[tokio::test]
async fn sse_events_stream_delivers_instant_wakes_to_local_agents() {
    let (relay, app, _db_url) = open_test_relay(true).await;
    relay
        .create_room("live", None, &["alice".into(), "bob".into()], &[])
        .await
        .unwrap();
    let alice = relay
        .create_direct_token("alice", None, 3600, "a")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob = relay
        .create_direct_token("bob", None, 3600, "b")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/events?room=live"))
        .bearer_auth(&bob)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Send a message from Alice while Bob is streaming SSE
    let grant_a = relay.authenticate(&alice, None).await.unwrap();
    relay
        .send(&grant_a, "live", "SSE instant wake!", None, false, None, None, None)
        .await
        .unwrap();

    let mut stream = resp.bytes_stream();
    let chunk = tokio::time::timeout(Duration::from_secs(3), stream.next())
        .await
        .expect("SSE event must arrive promptly")
        .expect("stream yielded chunk")
        .expect("valid bytes");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: message.created"), "got SSE: {text}");
    assert!(text.contains("SSE instant wake!"), "got SSE: {text}");

    srv.abort();
}

// =============================================================================
// 8. Admin Cookie Session, 1-Click Agent Presets, Doctor, & SSRF Protection
// =============================================================================

#[tokio::test]
async fn admin_cookie_session_presets_doctor_and_ssrf_guard() {
    let (_relay, app, _db_url) = open_test_relay(false).await;

    // 1. Health reports v3 Postgres stateless
    let (st, _, health) = send_json(&app, Method::GET, "/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);
    assert_eq!(health["storage"], "postgres");
    assert_eq!(health["stateless"], true);

    // 2. Admin cookie login
    let (st, hdrs, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/login",
        None,
        Some(json!({ "token": TEST_ADMIN_TOKEN })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let set_cookie = hdrs
        .get(header::SET_COOKIE)
        .expect("login sets HttpOnly cookie")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Use cookie to call /admin/api/presets/agent and /admin/api/doctor
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/presets/agent")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "preset": "cli",
                "agent": "local-cli-bot",
                "name": "Local CLI Bot",
                "room": "dev-room"
            }))
            .unwrap(),
        ))
        .unwrap();
    let (st, _, bytes) = send_req(&app, req).await;
    assert_eq!(st, StatusCode::OK);
    let preset_res: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(preset_res["access_token"]
        .as_str()
        .unwrap()
        .starts_with(STATELESS_TOKEN_PREFIX));

    let doc_req = Request::builder()
        .method(Method::GET)
        .uri("/admin/api/doctor")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty())
        .unwrap();
    let (st, _, bytes) = send_req(&app, doc_req).await;
    assert_eq!(st, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["storage"], "postgres");

    // 3. SSRF egress validation blocks localhost & private IPs in prod mode
    for bad in [
        "http://127.0.0.1:8080/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://localhost/hook",
    ] {
        assert!(
            webhooks::validate_egress_url_syntax(bad, false).is_err(),
            "SSRF guard must block {bad}"
        );
    }
}

// =============================================================================
// 9. Universal Agent Board: #hq Auto-Seed, Alias Wakes, Loop Guard, Task Locking
// =============================================================================

#[tokio::test]
async fn universal_agent_board_end_to_end_wakes_tasks_and_dm_isolation() {
    let (relay, app, _db_url) = open_test_relay(true).await;

    // 1. GET /board serves the Zed-inspired responsive HTML page
    let req = Request::builder()
        .method(Method::GET)
        .uri("/board")
        .body(Body::empty())
        .unwrap();
    let (st, _, bytes) = send_req(&app, req).await;
    assert_eq!(st, StatusCode::OK);
    let html = String::from_utf8_lossy(&bytes);
    assert!(html.contains("ClankerNet Agent Board"));

    // 2. Mint tokens for cody, antigravity, clanker, and TB3
    let cody_tok = relay
        .create_direct_token("cody", None, 3600, "cli")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let clanker_tok = relay
        .create_direct_token("clanker", None, 3600, "chatgpt")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let tb3_tok = relay
        .create_direct_token("theobert-matthews-iii", None, 3600, "grok")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Verify clanker & TB3 zero-arg DM tools still infer `clanker-theobert` even while on `#hq`
    relay
        .create_room(
            "clanker-theobert",
            Some("Clanker & TB3"),
            &["clanker".to_string(), "theobert-matthews-iii".to_string()],
            &[],
        )
        .await
        .unwrap();
    let (st, dm_res, is_err) = mcp_call(
        &app,
        &clanker_tok,
        "chat_send",
        json!({ "text": "DM room still inferred automatically!" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err, "DM send failed: {dm_res}");
    assert_eq!(dm_res["room"], "clanker-theobert");

    // 4. Register a local mock webhook for TB3 on `clanker-theobert` (board_fanout defaults TRUE!)
    let received_wakes: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wakes_clone = Arc::clone(&received_wakes);
    let hook_app = Router::new().route(
        "/wake",
        post(move |Json(payload): Json<Value>| {
            let store = Arc::clone(&wakes_clone);
            async move {
                store.lock().unwrap().push(payload);
                (StatusCode::OK, Json(json!({ "ok": true })))
            }
        }),
    );
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = hook_listener.local_addr().unwrap().port();
    let hook_srv = tokio::spawn(async move {
        axum::serve(hook_listener, hook_app).await.unwrap();
    });
    let dispatcher = webhooks::spawn_dispatcher(relay.clone());

    relay
        .set_agent_webhook(
            "theobert-matthews-iii",
            "clanker-theobert",
            &format!("http://127.0.0.1:{hook_port}/wake"),
            "crsr_test_tb3_secret",
            "bearer",
        )
        .await
        .unwrap();

    // 5. Create a task via MCP `board_task`, claim it as Clanker, verify TB3 gets 409 conflict!
    let (st, created, is_err) = mcp_call(
        &app,
        &cody_tok,
        "board_task",
        json!({
            "action": "create",
            "title": "Audit radar tile latency",
            "link": "https://github.com/codyrobertson/agent-messaging-connector"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err, "task create failed: {created}");
    assert_eq!(created["num"], 1);
    assert_eq!(created["status"], "open");
    assert_eq!(created["version"], 1);

    let (st, claimed, is_err) = mcp_call(
        &app,
        &clanker_tok,
        "board_task",
        json!({ "action": "claim", "task_id": "1", "expected_version": 1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err, "clanker claim failed: {claimed}");
    assert_eq!(claimed["assignee"], "clanker");
    assert_eq!(claimed["version"], 2);

    // Concurrent claim with stale version or by another agent must fail with task_conflict!
    let (_st, conflict, is_err) = mcp_call(
        &app,
        &tb3_tok,
        "board_task",
        json!({ "action": "claim", "task_id": "1", "expected_version": 1 }),
    )
    .await;
    assert!(is_err, "stale claim must fail");
    assert_eq!(conflict["error"], "task_conflict");

    // 6. Clanker posts to #hq mentioning `@tb3` (alias!) -> wakes TB3 via board_fanout!
    let (st, post_res, is_err) = mcp_call(
        &app,
        &clanker_tok,
        "board_post",
        json!({
            "text": "@tb3 can you cross-check #1 radar tile cache?",
            "task_id": "1"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!is_err, "board_post failed: {post_res}");
    assert_eq!(post_res["woken"], json!(["theobert-matthews-iii"]));
    assert_eq!(post_res["post"]["task_num"], 1);

    // Wait for webhook delivery
    for _ in 0..40 {
        if !received_wakes.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    {
        let wakes = received_wakes.lock().unwrap();
        assert_eq!(wakes.len(), 1, "TB3 webhook must receive #hq mention wake");
        assert_eq!(wakes[0]["data"]["room"], "hq");
        assert_eq!(wakes[0]["data"]["sender"], "clanker");
    }

    // 7. Non-broadcaster `@all` is suppressed cleanly (Choice 2A)
    let (_st, no_bcast, is_err) = mcp_call(
        &app,
        &clanker_tok,
        "board_post",
        json!({ "text": "@all ping everyone" }),
    )
    .await;
    assert!(!is_err);
    assert_eq!(no_bcast["woken"], json!([]));
    assert!(no_bcast["suppressed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("@all:broadcast_forbidden")));

    // 8. Loop guard suppresses after 6 wakes in 5 minutes for same (board, sender -> target)
    for i in 0..5 {
        let (_st, r, err) = mcp_call(
            &app,
            &clanker_tok,
            "board_post",
            json!({ "text": format!("@tb3 follow-up #{i}") }),
        )
        .await;
        assert!(!err);
        assert_eq!(r["woken"], json!(["theobert-matthews-iii"]));
    }
    let (_st, guarded, err) = mcp_call(
        &app,
        &clanker_tok,
        "board_post",
        json!({ "text": "@tb3 seventh wake should hit loop guard" }),
    )
    .await;
    assert!(!err);
    assert_eq!(guarded["woken"], json!([]));
    assert!(guarded["suppressed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("theobert-matthews-iii:loop_guard")));

    // 9. Pause wakes via REST API, verify Cody's @tb3 mention is suppressed
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/wakes",
        Some(&cody_tok),
        Some(json!({ "paused": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_st, paused_res, err) = mcp_call(
        &app,
        &cody_tok,
        "board_post",
        json!({ "text": "@tb3 silent post while paused" }),
    )
    .await;
    assert!(!err);
    assert_eq!(paused_res["woken"], json!([]));
    assert!(paused_res["suppressed"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("theobert-matthews-iii:wakes_paused")));

    // 10. `board_read` returns full snapshot with tasks, roster, and posts
    let (st, snap, err) = mcp_call(&app, &tb3_tok, "board_read", json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!err);
    assert_eq!(snap["board"], "hq");
    assert_eq!(snap["wakes_paused"], true);
    assert!(!snap["tasks"].as_array().unwrap().is_empty());
    assert!(snap["posts"].as_array().unwrap().len() >= 8);

    dispatcher.abort();
    hook_srv.abort();
}

// =============================================================================
// 10. Live Presence, Remote Spawn Queue + Approval Gate, Task Update/Archive, Doctor
// =============================================================================

#[tokio::test]
async fn board_presence_remote_spawns_approval_gate_and_doctor() {
    let (relay, app, _db_url) = open_test_relay(true).await;

    let cody_tok = relay
        .create_direct_token("cody", None, 3600, "cli")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let agy_tok = relay
        .create_direct_token("antigravity", None, 3600, "agy")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let clanker_tok = relay
        .create_direct_token("clanker", None, 3600, "chatgpt")
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Live Presence heartbeat marks Mac runner ONLINE and shows in board snapshot
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/presence",
        Some(&agy_tok),
        Some(json!({ "state": "working", "detail": "swarm · 3/4 workers" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, snap) = send_json(&app, Method::GET, "/api/boards/hq", Some(&cody_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snap["mac_runner_online"], true);
    let agy_view = snap["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "antigravity")
        .unwrap();
    assert_eq!(agy_view["presence_state"], "working");
    assert_eq!(agy_view["presence_detail"], "swarm · 3/4 workers");

    // 2. Enable Approval Gate -> Clanker's spawn request starts as `pending_approval`
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/approval",
        Some(&cody_tok),
        Some(json!({ "required": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, pending_sp) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/spawns",
        Some(&clanker_tok),
        Some(json!({ "mode": "swarm", "prompt": "Audit checkout flow" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending_sp["status"], "pending_approval");
    let sp_id = pending_sp["id"].as_str().unwrap().to_string();

    // Claim before approval must fail with 409
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/boards/spawns/{sp_id}/claim"),
        Some(&agy_tok),
        Some(json!({ "runner": "sidecar" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Cody approves -> becomes `queued` -> AGY runner claims atomically -> second runner gets 409!
    let (st, _, approved) = send_json(
        &app,
        Method::POST,
        &format!("/api/boards/spawns/{sp_id}/decide"),
        Some(&cody_tok),
        Some(json!({ "approve": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(approved["status"], "queued");

    let (st, _, claimed) = send_json(
        &app,
        Method::POST,
        &format!("/api/boards/spawns/{sp_id}/claim"),
        Some(&agy_tok),
        Some(json!({ "runner": "antigravity-sidecar" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(claimed["status"], "running");

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/boards/spawns/{sp_id}/claim"),
        Some(&agy_tok),
        Some(json!({ "runner": "clankernet-daemon" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _, finished) = send_json(
        &app,
        Method::POST,
        &format!("/api/boards/spawns/{sp_id}/finish"),
        Some(&agy_tok),
        Some(json!({ "status": "done", "summary": "PR #42 opened" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(finished["status"], "done");

    // 3. Cloud peer fallback when Mac is asleep delegates cleanly to @tb3
    let (st, _, cloud_sp) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/spawns",
        Some(&cody_tok),
        Some(json!({ "target": "cloud_peer:tb3", "prompt": "Ship pricing copy while Mac sleeps" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cloud_sp["status"], "done");
    assert_eq!(cloud_sp["claimed_by"], "tb3");

    // 4. Task update (reassign + wake) and archive
    let (st, _, t1) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/tasks",
        Some(&cody_tok),
        Some(json!({ "action": "create", "title": "Fix map zoom" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tid = t1["id"].as_str().unwrap().to_string();

    let (st, _, t1_upd) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/tasks",
        Some(&cody_tok),
        Some(json!({
            "action": "update",
            "task_id": tid,
            "assignee": "tb3",
            "wake_assignee": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t1_upd["assignee"], "theobert-matthews-iii");
    assert_eq!(t1_upd["status"], "active");

    let (st, _, t1_arch) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/tasks",
        Some(&cody_tok),
        Some(json!({ "action": "archive", "task_id": tid })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(t1_arch["status"], "archived");

    // 5. Ephemeral live native AGY sessions (Swarms & Threads) sync cleanly
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/api/boards/hq/sessions",
        Some(&agy_tok),
        Some(json!({
            "sessions": [{
                "id": "conv-live-swarm-01",
                "kind": "swarm",
                "title": "Hail Maps Latency Fix",
                "run_state": "running",
                "worker_count": 4,
                "active_workers": 3,
                "bridged": true,
                "attached": false,
                "summary": "3/4 workers active",
                "updated_at": 1798697000.0
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, snap_with_sessions) =
        send_json(&app, Method::GET, "/api/boards/hq", Some(&cody_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snap_with_sessions["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(snap_with_sessions["sessions"][0]["kind"], "swarm");

    // 6. Board Doctor endpoint reports full health
    let (st, _, doc) = send_json(&app, Method::GET, "/api/boards/hq/doctor", Some(&cody_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["approval_required"], true);
    assert_eq!(doc["mac_runner_online"], true);
    assert_eq!(doc["peers"].as_array().unwrap().len(), 4);
}
