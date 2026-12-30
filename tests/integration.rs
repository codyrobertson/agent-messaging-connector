use std::collections::HashMap;
use std::path::Path;

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose, Engine as _};
use clankernet::{
    crypto::{hmac_sha256_signature, now_secs, pkce_s256, sha256_hex, standard_webhook_signature},
    relay::Relay,
    server::build_router,
    types::{ServerConfig, MAX_BODY_BYTES, MAX_REQUEST_BYTES},
    webhooks,
};
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const TEST_PUBLIC_URL: &str = "https://relay.example.test";
const TEST_ADMIN_TOKEN: &str = "super-secret-admin-token-for-tests";

fn test_config(db_path: &Path, development: bool, signing_secret: Option<&str>) -> ServerConfig {
    ServerConfig {
        public_url: if development {
            "http://127.0.0.1:8080".to_string()
        } else {
            TEST_PUBLIC_URL.to_string()
        },
        db_path: db_path.to_path_buf(),
        bind_addr: "127.0.0.1:0".to_string(),
        development,
        admin_hash: Some(sha256_hex(TEST_ADMIN_TOKEN)),
        signing_secret: signing_secret.map(ToOwned::to_owned),
    }
}

fn open_test_relay(dir: &TempDir) -> (Relay, Router) {
    let relay = Relay::open(test_config(&dir.path().join("relay.sqlite3"), false, None))
        .expect("open relay");
    let app = build_router(relay.clone());
    (relay, app)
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
// 1. CRITICAL: Exact Legacy `grok-isolated-v1` (TB3 Live Railway) Migration Test
// =============================================================================

#[test]
fn legacy_grok_isolated_v1_migration_preserves_tb3_tokens_and_history() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("relay.sqlite3");
    let marker_path = dir.path().join("grok-isolated-v1");
    let legacy_base = "https://grok-relay.up.railway.app";
    std::fs::write(&marker_path, legacy_base).unwrap();

    // Known live credentials simulating TB3's existing Railway enrollment.
    let tb3_client_id = "grok-legacy-tb3-client-id-abc123";
    let tb3_redirect = "https://grok.com/mcp/oauth/callback";
    let tb3_grant_id = "legacy-grant-tb3-001";
    let tb3_access = "legacy-tb3-live-access-token-xyz";
    let tb3_refresh = "legacy-tb3-live-refresh-token-uvw";
    let existing_msg_id = "legacy-msg-0001";
    let existing_sub_id = "legacy-sub-0001";
    let bootstrap_hash = sha256_hex("some-old-bootstrap-invite");
    let now = now_secs();

    // Create the EXACT schema from origin/feat/isolated-grok-relay-20261230:
    // agent_connector/core.py + agent_connector/grok.py
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS paused_rooms(room TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, agent TEXT, scopes TEXT, expires REAL);
            CREATE TABLE IF NOT EXISTS requests(hash TEXT PRIMARY KEY, payload TEXT, expires REAL);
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
            CREATE TABLE IF NOT EXISTS grok_bootstrap(agent TEXT PRIMARY KEY, hash TEXT NOT NULL);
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
            CREATE INDEX IF NOT EXISTS inbox ON messages(recipient,seq);
            CREATE INDEX IF NOT EXISTS pending ON deliveries(state,due);
            "#,
        )
        .unwrap();

        conn.execute(
            "INSERT INTO grok_clients(id, redirect) VALUES(?1, ?2)",
            params![tb3_client_id, tb3_redirect],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO grok_bootstrap(agent, hash) VALUES(?1, ?2)",
            params!["theobert-matthews-iii", bootstrap_hash],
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
            "INSERT INTO messages(id, room, sender, recipient, body, created, ack) \
             VALUES(?1, 'clanker-theobert', 'clanker', 'theobert-matthews-iii', 'Hey TB3, welcome to v2!', ?2, NULL)",
            params![existing_msg_id, now - 120.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO subscriptions(id, grant_id, agent, room, url, secret, expires) \
             VALUES(?1, ?2, 'theobert-matthews-iii', 'clanker-theobert', 'https://grok.com/hooks/tb3', 'legacy-secret', ?3)",
            params![existing_sub_id, tb3_grant_id, now + 86400.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO callback_checks(id, verified) VALUES(?1, ?2)",
            params![existing_sub_id, now - 60.0],
        )
        .unwrap();
    }

    // Boot v2 Relay directly against the legacy Railway database (twice, to prove idempotency).
    let cfg = ServerConfig {
        public_url: legacy_base.to_string(),
        db_path: db_path.clone(),
        bind_addr: "127.0.0.1:0".to_string(),
        development: false,
        admin_hash: None,
        signing_secret: None,
    };
    let _first = Relay::open(cfg.clone()).expect("first v2 boot on legacy DB");
    let relay = Relay::open(cfg).expect("idempotent second v2 boot on legacy DB");

    // 1. TB3's existing access token STILL authenticates with zero re-enrollment!
    let tb3_grant = relay
        .authenticate(tb3_access, Some("messages:read"))
        .expect("TB3 existing access token must authenticate");
    assert_eq!(tb3_grant.agent, "theobert-matthews-iii");
    assert_eq!(tb3_grant.agent_name, "TB3");
    assert_eq!(tb3_grant.client, tb3_client_id);

    // 2. TB3 can immediately call rooms, inbox, send, ack, receipt!
    let rooms = relay.rooms(&tb3_grant).expect("TB3 rooms");
    let room_arr = rooms["rooms"].as_array().unwrap();
    assert_eq!(room_arr.len(), 1);
    assert_eq!(room_arr[0]["id"], "clanker-theobert");
    assert_eq!(room_arr[0]["unread_count"], 1);

    let inbox = relay
        .inbox(&tb3_grant, "clanker-theobert", true, 0, 50, false, false)
        .expect("TB3 inbox");
    assert_eq!(inbox.messages.len(), 1);
    assert_eq!(inbox.messages[0].message_id, existing_msg_id);
    assert_eq!(inbox.messages[0].body, "Hey TB3, welcome to v2!");
    assert_eq!(inbox.messages[0].sender, "clanker");

    let ack = relay
        .ack(&tb3_grant, Some(existing_msg_id), None, None, None)
        .expect("TB3 ack");
    assert_eq!(ack.acknowledged, 1);

    let sent = relay
        .send(
            &tb3_grant,
            "clanker-theobert",
            "TB3 online after migration",
            None, // auto-select clanker!
            false,
            None,
            Some(existing_msg_id),
            Some(json!({"migrated": true})),
        )
        .expect("TB3 send");
    assert_eq!(sent.messages.len(), 1);
    assert_eq!(sent.messages[0].recipient, "clanker");

    let rcpt = relay
        .receipt(&tb3_grant, &sent.messages[0].message_id)
        .expect("TB3 receipt");
    assert_eq!(rcpt.message_id, sent.messages[0].message_id);
    assert!(rcpt.acknowledged_at.is_none());

    // 3. TB3's existing refresh token STILL rotates cleanly!
    let rotated = relay
        .rotate_refresh_token(tb3_refresh, tb3_client_id)
        .expect("TB3 existing refresh token must rotate");
    let new_access = rotated["access_token"].as_str().unwrap();
    let new_refresh = rotated["refresh_token"].as_str().unwrap();
    assert_ne!(new_access, tb3_access);
    assert_ne!(new_refresh, tb3_refresh);
    let authed_new = relay
        .authenticate(new_access, Some("messages:send"))
        .expect("rotated access token works");
    assert_eq!(authed_new.agent, "theobert-matthews-iii");

    // 4. All pre-existing grok_clients, grok_bootstrap, messages, and migrated OAuth clients are preserved!
    let conn = relay.db().unwrap();
    let grok_clients_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM grok_clients", [], |r| r.get(0))
        .unwrap();
    assert_eq!(grok_clients_count, 1);
    let grok_bootstrap_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM grok_bootstrap", [], |r| r.get(0))
        .unwrap();
    assert_eq!(grok_bootstrap_count, 1);
    assert!(relay.get_oauth_client(tb3_client_id).unwrap().is_some());
    assert!(relay
        .get_oauth_client("https://chatgpt.com/oauth/client.json")
        .unwrap()
        .is_some());
    assert!(relay
        .get_oauth_client("grok-theobert-public")
        .unwrap()
        .is_some());
    let preserved_sub_format: String = conn
        .query_row(
            "SELECT format FROM subscriptions WHERE id = ?1",
            params![existing_sub_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(preserved_sub_format, "standard");
}

// =============================================================================
// 2. Stateless Multi-Replica OAuth Flow + Discovery + DCR + PKCE + Reuse Revocation
// =============================================================================

#[tokio::test]
async fn oauth_discovery_dcr_stateless_cross_instance_and_pkce_rotation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("relay.sqlite3");

    // Two completely separate Relay instances sharing the same DB & signing secret
    // (simulating container restart or horizontal multi-replica deployment).
    let relay_a = Relay::open(test_config(&db_path, false, Some("shared-hmac-secret-123"))).unwrap();
    let app_a = build_router(relay_a.clone());

    let relay_b = Relay::open(test_config(&db_path, false, Some("shared-hmac-secret-123"))).unwrap();
    let app_b = build_router(relay_b.clone());

    relay_a
        .create_room("ops", Some("Ops"), &["alice".into(), "bob".into()], &[])
        .unwrap();
    let invite = relay_a
        .create_invite("alice", None, 3600)
        .unwrap()["invitation"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. OAuth discovery metadata endpoints (RFC 9728, RFC 8414, OIDC alias)
    for uri in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let (st, _, doc) = send_json(&app_a, Method::GET, uri, None, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}");
        assert_eq!(doc["resource"], format!("{TEST_PUBLIC_URL}/mcp"));
        assert_eq!(doc["authorization_servers"][0], TEST_PUBLIC_URL);
    }
    for uri in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let (st, _, doc) = send_json(&app_a, Method::GET, uri, None, None).await;
        assert_eq!(st, StatusCode::OK, "{uri}");
        assert_eq!(doc["registration_endpoint"], format!("{TEST_PUBLIC_URL}/oauth/register"));
        assert_eq!(doc["client_id_metadata_document_supported"], true);
        assert_eq!(doc["code_challenge_methods_supported"][0], "S256");
        assert_eq!(doc["authorization_response_iss_parameter_supported"], true);
    }

    // 2. Public DCR with multiple redirect_uris (arbitrary HTTPS + IPv4/IPv6 localhost)
    let (st, _, pub_client) = send_json(
        &app_a,
        Method::POST,
        "/oauth/register",
        None,
        Some(json!({
            "client_name": "Test Public Client",
            "redirect_uris": [
                "https://arbitrary.client.example/cb",
                "http://127.0.0.1:4321/callback",
                "http://localhost:9999/cb",
                "http://[::1]:8765/cb"
            ],
            "token_endpoint_auth_method": "none"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let client_id = pub_client["client_id"].as_str().unwrap().to_string();
    assert!(pub_client.get("client_secret").is_none());

    // 3. Explicit mismatched `resource` is REJECTED on /oauth/authorize
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO0123456789";
    let challenge = pkce_s256(verifier);
    let bad_res_uri = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&resource={}",
        client_id,
        "https%3A%2F%2Farbitrary.client.example%2Fcb",
        challenge,
        "https%3A%2F%2Fevil.example%2Fmcp"
    );
    let (st, _, _) = send_req(
        &app_a,
        Request::builder().uri(&bad_res_uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Omitted `resource`, `scope`, and `state` are TOLERATED on instance A
    let auth_uri = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
        client_id,
        "https%3A%2F%2Farbitrary.client.example%2Fcb",
        challenge
    );
    let (st, hdrs, bytes) = send_req(
        &app_a,
        Request::builder().uri(&auth_uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Stateless: NO Set-Cookie header!
    assert!(hdrs.get(header::SET_COOKIE).is_none());
    let html = String::from_utf8(bytes).unwrap();
    let state_token = extract_hidden_request_token(&html);

    // 5. Tampered state token is rejected on instance B
    let mut tampered = state_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let (st, _, _) = send_form(
        &app_b,
        "/oauth/authorize",
        None,
        &[("request", &tampered), ("invitation", &invite)],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 6. Wrong invite code on instance B re-renders 400 HTML with inline error and same valid token
    let (st, _, err_html) = send_form(
        &app_b,
        "/oauth/authorize",
        None,
        &[("request", &state_token), ("invitation", "wrong-code-typo")],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(err_html.contains(r#"role="alert""#));

    // 7. Real invite code submitted to instance B (different Relay instance!) succeeds with 303
    let (st, hdrs, _) = send_form(
        &app_b,
        "/oauth/authorize",
        None,
        &[("request", &state_token), ("invitation", &invite)],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let loc = hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let q = query_map(loc);
    assert_eq!(q.get("iss").map(String::as_str), Some(TEST_PUBLIC_URL));
    assert!(!q.contains_key("state"));
    let code = q.get("code").unwrap().clone();

    // 8. Token exchange on instance A (omitted resource tolerated!)
    let (st, _, tok_body) = send_form(
        &app_a,
        "/oauth/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &client_id),
            ("redirect_uri", "https://arbitrary.client.example/cb"),
            ("code_verifier", verifier),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "token body: {tok_body}");
    let toks: Value = serde_json::from_str(&tok_body).unwrap();
    let access1 = toks["access_token"].as_str().unwrap().to_string();
    let refresh1 = toks["refresh_token"].as_str().unwrap().to_string();

    // 9. Refresh token rotation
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
    assert_eq!(st, StatusCode::OK, "rot body: {rot_body}");
    let toks2: Value = serde_json::from_str(&rot_body).unwrap();
    let access2 = toks2["access_token"].as_str().unwrap().to_string();
    assert!(relay_a.authenticate(&access2, None).is_ok());

    // 10. Refresh token REUSE revokes entire grant family (including access2!)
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
    assert!(relay_a.authenticate(&access1, None).is_err());
    assert!(relay_a.authenticate(&access2, None).is_err());
}

#[tokio::test]
async fn dcr_confidential_clients_post_and_basic_auth() {
    let dir = TempDir::new().unwrap();
    let (relay, app) = open_test_relay(&dir);
    relay
        .create_room("r1", None, &["alice".into(), "bob".into()], &[])
        .unwrap();

    for method in ["client_secret_post", "client_secret_basic"] {
        let (st, _, reg) = send_json(
            &app,
            Method::POST,
            "/oauth/register",
            None,
            Some(json!({
                "client_name": format!("Confidential {method}"),
                "redirect_uris": ["https://conf.example/cb"],
                "token_endpoint_auth_method": method
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let cid = reg["client_id"].as_str().unwrap().to_string();
        let csec = reg["client_secret"].as_str().unwrap().to_string();

        let invite = relay.create_invite("alice", None, 3600).unwrap()["invitation"]
            .as_str()
            .unwrap()
            .to_string();
        let verifier = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
        let challenge = pkce_s256(verifier);

        let auth_uri = format!(
            "/oauth/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fconf.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256&state=xyz"
        );
        let (st, _, html_bytes) = send_req(
            &app,
            Request::builder().uri(&auth_uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let state_tok = extract_hidden_request_token(&String::from_utf8(html_bytes).unwrap());

        let (st, hdrs, _) = send_form(
            &app,
            "/oauth/authorize",
            None,
            &[("request", &state_tok), ("invitation", &invite)],
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        let q = query_map(hdrs.get(header::LOCATION).unwrap().to_str().unwrap());
        assert_eq!(q.get("state").map(String::as_str), Some("xyz"));
        let code = q["code"].clone();

        let (st, _, body) = if method == "client_secret_basic" {
            send_form(
                &app,
                "/oauth/token",
                Some((&cid, &csec)),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", "https://conf.example/cb"),
                    ("code_verifier", verifier),
                ],
            )
            .await
        } else {
            send_form(
                &app,
                "/oauth/token",
                None,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("client_id", &cid),
                    ("client_secret", &csec),
                    ("redirect_uri", "https://conf.example/cb"),
                    ("code_verifier", verifier),
                ],
            )
            .await
        };
        assert_eq!(st, StatusCode::OK, "{method}: {body}");
        let toks: Value = serde_json::from_str(&body).unwrap();
        let access = toks["access_token"].as_str().unwrap();
        let refresh = toks["refresh_token"].as_str().unwrap();
        assert!(relay.authenticate(access, None).is_ok());

        // Wrong secret on refresh must fail with 401
        let (st, _, _) = if method == "client_secret_basic" {
            send_form(
                &app,
                "/oauth/token",
                Some((&cid, "wrong-secret")),
                &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
            )
            .await
        } else {
            send_form(
                &app,
                "/oauth/token",
                None,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh),
                    ("client_id", &cid),
                    ("client_secret", "wrong-secret"),
                ],
            )
            .await
        };
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
}

// =============================================================================
// 3. MCP Protocol Versions, All 7 Tools, Scope Checks, Cross-Room Isolation
// =============================================================================

#[tokio::test]
async fn mcp_protocol_versions_tools_scopes_and_messaging_semantics() {
    let dir = TempDir::new().unwrap();
    let (relay, app) = open_test_relay(&dir);

    relay
        .create_room(
            "pair",
            Some("Alice & Bob"),
            &["alice".into(), "bob".into()],
            &[],
        )
        .unwrap();
    relay
        .create_room(
            "group",
            Some("All Hands"),
            &["alice".into(), "bob".into(), "carol".into()],
            &["alice".into()],
        )
        .unwrap();

    let alice = relay
        .create_direct_token("alice", None, 3600, "cli-a")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob = relay
        .create_direct_token("bob", None, 3600, "cli-b")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let carol_ro = relay
        .create_direct_token("carol", Some(vec!["messages:read".into()]), 3600, "ro")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // GET /mcp -> 405 Method Not Allowed JSON
    let (st, _, body) = send_json(&app, Method::GET, "/mcp", None, None).await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body["error"], "method_not_allowed");

    // Unauthenticated POST /mcp -> 401 with WWW-Authenticate resource_metadata
    let (st, hdrs, _) = send_json(
        &app,
        Method::POST,
        "/mcp",
        None,
        Some(json!({"jsonrpc":"2.0","id":1,"method":"ping"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let www = hdrs
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("resource_metadata="));
    assert!(www.contains("/.well-known/oauth-protected-resource/mcp"));

    // All 4 MCP protocol versions negotiate cleanly
    for ver in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {alice}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("MCP-Protocol-Version", ver)
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                }))
                .unwrap(),
            ))
            .unwrap();
        let (st, _, bytes) = send_req(&app, req).await;
        assert_eq!(st, StatusCode::OK, "version {ver}");
        let resp: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(resp["result"]["protocolVersion"], ver);
        // Zero preachy boilerplate in instructions
        let instr = resp["result"]["instructions"]
            .as_str()
            .unwrap()
            .to_lowercase();
        for banned in ["safety", "ethic", "ideolog", "must obey", "policy violation"] {
            assert!(!instr.contains(banned), "unexpected preachy word '{banned}'");
        }
    }

    // Unsupported MCP-Protocol-Version rejected with 400
    let bad_ver_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {alice}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("MCP-Protocol-Version", "1999-01-01")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    let (st, _, _) = send_req(&app, bad_ver_req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Notification (no id) -> 202 Accepted
    let (st, _, bytes) = send_req(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {alice}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(bytes.is_empty());

    // tools/list returns all 7 v2 tools
    let (st, _, tools_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&alice),
        Some(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "rooms",
            "send",
            "inbox",
            "ack",
            "receipt",
            "subscribe",
            "unsubscribe"
        ]
    );

    // rooms tool
    let (_, rooms_val, err) = mcp_call(&app, &alice, "rooms", json!({})).await;
    assert!(!err);
    assert_eq!(rooms_val["agent"], "alice");
    assert_eq!(rooms_val["rooms"].as_array().unwrap().len(), 2);

    // send: 2-agent auto-recipient + optional idempotency + reply_to + metadata
    let (_, sent1, err) = mcp_call(
        &app,
        &alice,
        "send",
        json!({
            "room": "pair",
            "body": "hello bob",
            "idempotency_key": "k1",
            "reply_to": "root-0",
            "metadata": {"b": 2, "a": 1}
        }),
    )
    .await;
    assert!(!err);
    let msg1_id = sent1["messages"][0]["message_id"].as_str().unwrap().to_string();
    assert_eq!(sent1["messages"][0]["recipient"], "bob");

    // Same idempotency key with reordered metadata keys returns identical cached result
    let (_, sent1_dup, err) = mcp_call(
        &app,
        &alice,
        "send",
        json!({
            "room": "pair",
            "body": "hello bob",
            "idempotency_key": "k1",
            "reply_to": "root-0",
            "metadata": {"a": 1, "b": 2}
        }),
    )
    .await;
    assert!(!err);
    assert_eq!(sent1_dup["messages"][0]["message_id"], msg1_id);

    // Same idempotency key with DIFFERENT body fails with idempotency_conflict
    let (_, conflict_val, err) = mcp_call(
        &app,
        &alice,
        "send",
        json!({
            "room": "pair",
            "body": "different body",
            "idempotency_key": "k1"
        }),
    )
    .await;
    assert!(err);
    assert!(conflict_val.as_str().unwrap().contains("idempotency_conflict"));

    // 64 KiB body succeeds; 64 KiB + 1 byte fails
    let max_body = "x".repeat(MAX_BODY_BYTES);
    let (_, big_sent, err) =
        mcp_call(&app, &alice, "send", json!({"room": "pair", "body": max_body})).await;
    assert!(!err);
    let big_id = big_sent["messages"][0]["message_id"].as_str().unwrap().to_string();

    let too_big = "x".repeat(MAX_BODY_BYTES + 1);
    let (_, too_big_err, err) =
        mcp_call(&app, &alice, "send", json!({"room": "pair", "body": too_big})).await;
    assert!(err);
    assert!(too_big_err.as_str().unwrap().contains("body_too_large"));

    // Broadcast allowed for alice in `group`, forbidden for bob
    let (_, bc_sent, err) = mcp_call(
        &app,
        &alice,
        "send",
        json!({"room": "group", "body": "broadcast!", "broadcast": true}),
    )
    .await;
    assert!(!err);
    assert_eq!(bc_sent["messages"].as_array().unwrap().len(), 2);

    let (_, bc_denied, err) = mcp_call(
        &app,
        &bob,
        "send",
        json!({"room": "group", "body": "nope", "broadcast": true}),
    )
    .await;
    assert!(err);
    assert!(bc_denied.as_str().unwrap().contains("broadcast_forbidden"));

    // Scope check: read-only carol cannot send or subscribe
    let (_, ro_send, err) = mcp_call(
        &app,
        &carol_ro,
        "send",
        json!({"room": "group", "recipient": "alice", "body": "hi"}),
    )
    .await;
    assert!(err);
    assert!(ro_send.as_str().unwrap().contains("insufficient_scope"));

    // Cross-room isolation: carol cannot read `pair`
    let (_, cross_err, err) =
        mcp_call(&app, &carol_ro, "inbox", json!({"room": "pair"})).await;
    assert!(err);
    assert!(cross_err.as_str().unwrap().contains("not_a_member"));

    // Cross-agent receipt isolation: carol cannot inspect alice->bob receipt
    let (_, rcpt_err, err) =
        mcp_call(&app, &carol_ro, "receipt", json!({"message_id": msg1_id})).await;
    assert!(err);
    assert!(rcpt_err.as_str().unwrap().contains("message_not_found"));

    // Bob inbox: unread_only + include_sent + mark_read
    let (_, inbox_val, err) = mcp_call(
        &app,
        &bob,
        "inbox",
        json!({"room": "pair", "unread_only": true, "include_sent": false, "mark_read": false}),
    )
    .await;
    assert!(!err);
    assert_eq!(inbox_val["messages"].as_array().unwrap().len(), 2);
    assert_eq!(inbox_val["unread_remaining"], 2);

    // Batch ack + through_seq ack
    let (_, ack_res, err) = mcp_call(
        &app,
        &bob,
        "ack",
        json!({"message_ids": [msg1_id, big_id]}),
    )
    .await;
    assert!(!err);
    assert_eq!(ack_res["acknowledged"], 2);

    // Receipt confirms acknowledgement for alice
    let (_, rcpt, err) = mcp_call(&app, &alice, "receipt", json!({"message_id": msg1_id})).await;
    assert!(!err);
    assert!(rcpt["acknowledged_at"].is_number());

    // Ack through_seq in group for bob
    let (_, grp_inbox, err) = mcp_call(
        &app,
        &bob,
        "inbox",
        json!({"room": "group", "unread_only": true}),
    )
    .await;
    assert!(!err);
    let seq = grp_inbox["messages"][0]["seq"].as_i64().unwrap();
    let (_, seq_ack, err) = mcp_call(
        &app,
        &bob,
        "ack",
        json!({"room": "group", "through_seq": seq}),
    )
    .await;
    assert!(!err);
    assert_eq!(seq_ack["acknowledged"], 1);

    // events/list works
    let (st, _, ev_list) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&alice),
        Some(json!({"jsonrpc":"2.0","id":3,"method":"events/list"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ev_list["result"]["events"][0]["name"], "message.created");
    assert_eq!(ev_list["result"]["events"][0]["delivery"], json!(["webhook"]));
    let enum_rooms = ev_list["result"]["events"][0]["inputSchema"]["properties"]["room"]["enum"]
        .as_array()
        .unwrap();
    assert!(enum_rooms.contains(&json!("pair")));
    assert!(enum_rooms.contains(&json!("group")));
    assert_eq!(
        ev_list["result"]["events"][0]["payloadSchema"]["required"],
        json!(["message_id", "room", "sender", "seq"])
    );

    // Legacy v1 tool aliases remain callable seamlessly for cached connectors
    let (_, legacy_rooms, err) = mcp_call(&app, &alice, "agent_rooms", json!({})).await;
    assert!(!err);
    assert_eq!(legacy_rooms["agent"], "alice");

    let (_, legacy_sent, err) = mcp_call(
        &app,
        &alice,
        "agent_send",
        json!({"room": "pair", "recipient": "bob", "body": "legacy alias hi", "idempotency_key": "legacy-k1"}),
    )
    .await;
    assert!(!err);
    let legacy_mid = legacy_sent["messages"][0]["message_id"].as_str().unwrap().to_string();

    let (_, legacy_inbox, err) = mcp_call(&app, &bob, "agent_inbox", json!({"room": "pair"})).await;
    assert!(!err);
    assert!(legacy_inbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["message_id"] == legacy_mid));

    let (_, legacy_ack, err) = mcp_call(
        &app,
        &bob,
        "agent_acknowledge",
        json!({"message_id": legacy_mid}),
    )
    .await;
    assert!(!err);
    assert_eq!(legacy_ack["acknowledged"], 1);

    // Calling agent_inbox again still returns acknowledged messages by default (v1 semantics)
    let (_, legacy_inbox_after, err) = mcp_call(&app, &bob, "agent_inbox", json!({"room": "pair"})).await;
    assert!(!err);
    assert!(legacy_inbox_after["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["message_id"] == legacy_mid));

    let (_, legacy_rcpt, err) = mcp_call(
        &app,
        &alice,
        "agent_receipt",
        json!({"message_id": legacy_mid}),
    )
    .await;
    assert!(!err);
    assert!(legacy_rcpt["acknowledged_at"].is_number());
}

// =============================================================================
// 4. Webhooks (Standard Challenge + Signature, HMAC-SHA256, SSRF Blocking)
// =============================================================================

#[tokio::test]
async fn webhooks_standard_challenge_hmac_and_ssrf_blocking() {
    // SSRF blocking in production mode (development = false)
    for bad in [
        "http://example.com/hook",
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.5/hook",
        "https://192.168.1.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/hook",
        "https://[::1]/hook",
        "https://[fc00::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://user:pass@example.com/hook",
        "https://example.com/hook#frag",
    ] {
        let res = webhooks::validate_egress_url(bad, false).await;
        assert!(res.is_err(), "SSRF check MUST reject {bad}");
    }

    // Local webhook mock server in development mode
    type CapturedWebhooks = std::sync::Arc<tokio::sync::Mutex<Vec<(HeaderMap, Vec<u8>)>>>;
    let captured: CapturedWebhooks = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let cap_clone = captured.clone();
    let last_verify_sub_id: std::sync::Arc<tokio::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let verify_cap = last_verify_sub_id.clone();

    let hook_app = Router::new()
        .route(
            "/std",
            post(
                move |State((cap, vcap)): State<(CapturedWebhooks, std::sync::Arc<tokio::sync::Mutex<Option<String>>>)>,
                      headers: HeaderMap,
                      body: axum::body::Bytes| async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    if v.get("type").and_then(Value::as_str) == Some("verification") {
                        let sid = headers
                            .get("x-mcp-subscription-id")
                            .and_then(|h| h.to_str().ok())
                            .map(ToOwned::to_owned);
                        *vcap.lock().await = sid;
                        let ch = v["challenge"].as_str().unwrap_or("").to_string();
                        return Json(json!({ "challenge": ch }));
                    }
                    cap.lock().await.push((headers, body.to_vec()));
                    Json(json!({ "ok": true }))
                },
            ),
        )
        .route(
            "/hmac",
            post(
                |State((cap, _)): State<(CapturedWebhooks, std::sync::Arc<tokio::sync::Mutex<Option<String>>>)>,
                 headers: HeaderMap,
                 body: axum::body::Bytes| async move {
                    cap.lock().await.push((headers, body.to_vec()));
                    Json(json!({ "ok": true }))
                },
            ),
        )
        .with_state((cap_clone, verify_cap));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, hook_app).await.unwrap();
    });

    let dir = TempDir::new().unwrap();
    let relay = Relay::open(test_config(&dir.path().join("dev.db"), true, None)).unwrap();
    let app = build_router(relay.clone());
    relay
        .create_room("wh-room", None, &["alice".into(), "bob".into()], &[])
        .unwrap();
    let alice = relay
        .create_direct_token("alice", None, 3600, "a")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob = relay
        .create_direct_token("bob", None, 3600, "b")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let std_secret = format!("whsec_{}", general_purpose::STANDARD.encode([42u8; 32]));
    let std_url = format!("http://127.0.0.1:{}/std", addr.port());
    let hmac_secret = "my-shared-hmac-secret";
    let hmac_url = format!("http://127.0.0.1:{}/hmac", addr.port());

    // Subscribe via ChatGPT native MCP `events/subscribe` nested format (triggers challenge verification!)
    let (st, _, sub_rpc) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&bob),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "events/subscribe",
            "params": {
                "name": "message.created",
                "arguments": { "room": "wh-room" },
                "delivery": {
                    "mode": "webhook",
                    "url": std_url,
                    "secret": std_secret
                },
                "ttlMs": 86400000
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "events/subscribe failed: {sub_rpc}");
    let std_sub_id = sub_rpc["result"]["id"].as_str().unwrap().to_string();
    assert!(
        sub_rpc["result"]["refreshBefore"]
            .as_str()
            .unwrap()
            .ends_with('Z'),
        "refreshBefore must be RFC3339 UTC: {sub_rpc}"
    );
    assert_eq!(sub_rpc["result"]["cursor"], Value::Null);
    assert_eq!(sub_rpc["result"]["truncated"], false);

    // Subscribe via MCP `subscribe` tool with hmac-sha256
    let (_, hmac_sub, err) = mcp_call(
        &app,
        &bob,
        "subscribe",
        json!({
            "room": "wh-room",
            "url": hmac_url,
            "secret": hmac_secret,
            "format": "hmac-sha256"
        }),
    )
    .await;
    assert!(!err, "hmac subscribe failed: {hmac_sub}");

    // Spawn dispatcher and send a message from alice -> bob
    let disp = webhooks::spawn_dispatcher(relay.clone());
    let (_, _, err) =
        mcp_call(&app, &alice, "send", json!({"room": "wh-room", "body": "ping webhook"})).await;
    assert!(!err);

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    disp.abort();

    let events = captured.lock().await;
    assert_eq!(events.len(), 2, "expected 2 delivered webhooks (standard + hmac-sha256)");

    let mut saw_std = false;
    let mut saw_hmac = false;
    for (hdrs, raw_body) in events.iter() {
        if let Some(sig) = hdrs.get("webhook-signature").and_then(|v| v.to_str().ok()) {
            let ev_id = hdrs.get("webhook-id").unwrap().to_str().unwrap();
            let ts: i64 = hdrs
                .get("webhook-timestamp")
                .unwrap()
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let expected =
                standard_webhook_signature(&std_secret, ev_id, ts, raw_body).unwrap();
            assert_eq!(sig, expected);
            assert_eq!(
                hdrs.get("x-mcp-subscription-id").unwrap().to_str().unwrap(),
                std_sub_id
            );
            let parsed_ev: Value = serde_json::from_slice(raw_body).unwrap();
            assert_eq!(parsed_ev["eventId"], ev_id);
            assert_eq!(parsed_ev["name"], "message.created");
            assert_eq!(parsed_ev["cursor"], Value::Null);
            assert!(parsed_ev["timestamp"].as_str().unwrap().ends_with('Z'));
            assert_eq!(parsed_ev["data"]["room"], "wh-room");
            assert_eq!(parsed_ev["data"]["sender"], "alice");
            saw_std = true;
        }
        if let Some(sig) = hdrs.get("x-hub-signature-256").and_then(|v| v.to_str().ok()) {
            let expected = hmac_sha256_signature(hmac_secret, raw_body).unwrap();
            assert_eq!(sig, expected);
            // Double check independently with raw Hmac<Sha256>
            let mut mac = Hmac::<Sha256>::new_from_slice(hmac_secret.as_bytes()).unwrap();
            mac.update(raw_body);
            assert_eq!(sig, format!("sha256={}", hex::encode(mac.finalize().into_bytes())));
            let parsed_ev: Value = serde_json::from_slice(raw_body).unwrap();
            assert_eq!(parsed_ev["name"], "message.created");
            assert_eq!(parsed_ev["data"]["sender"], "alice");
            saw_hmac = true;
        }
    }
    assert!(saw_std && saw_hmac);
    drop(events);

    // Unsubscribe via ChatGPT native events/unsubscribe ({name, arguments, delivery})
    let (st, _, unsub_resp) = send_json(
        &app,
        Method::POST,
        "/mcp",
        Some(&bob),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "events/unsubscribe",
            "params": {
                "name": "message.created",
                "arguments": { "room": "wh-room" },
                "delivery": { "mode": "webhook", "url": std_url }
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unsub_resp["result"]["unsubscribed"], true);

    // Also verify `bearer` webhook format (Authorization: Bearer + X-Hub-Signature-256)
    let bearer_url = format!("http://127.0.0.1:{}/hmac", addr.port());
    let bearer_secret = "crsr_test_bearer_webhook_key_123456";
    let (_, bearer_sub, err) = mcp_call(
        &app,
        &bob,
        "subscribe",
        json!({
            "room": "wh-room",
            "url": bearer_url,
            "secret": bearer_secret,
            "format": "bearer"
        }),
    )
    .await;
    assert!(!err, "bearer subscribe failed: {bearer_sub}");
    captured.lock().await.clear();
    let disp2 = webhooks::spawn_dispatcher(relay.clone());
    let (_, _, err) =
        mcp_call(&app, &alice, "send", json!({"room": "wh-room", "body": "ping bearer"})).await;
    assert!(!err);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    disp2.abort();
    let bearer_events = captured.lock().await;
    assert!(
        bearer_events.iter().any(|(h, raw)| {
            let parsed: Value = serde_json::from_slice(raw).unwrap_or(Value::Null);
            h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
                == Some("Bearer crsr_test_bearer_webhook_key_123456")
                && h.get("x-hub-signature-256").is_some()
                && parsed["data"]["body"] == "ping bearer"
                && parsed["data"]["sender"] == "alice"
        }),
        "expected Authorization: Bearer + X-Hub-Signature-256 delivery with inline message body"
    );
    drop(bearer_events);

    // Verify Admin API /admin/api/webhooks/test probes the live webhook and returns HTTP 200 + latency_ms
    let (st, _, test_resp) = send_json(
        &app,
        Method::POST,
        "/admin/api/webhooks/test",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({ "agent": "bob", "room": "wh-room" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "webhook test failed: {test_resp}");
    assert_eq!(test_resp["ok"], true);
    assert_eq!(test_resp["http_status"], 200);
    assert!(test_resp["latency_ms"].is_number());

    // Regression: re-subscribing to the same URL reuses the EXACT existing subscription_id
    // during verify_challenge!
    *last_verify_sub_id.lock().await = None;
    let (_, resub_val, err) = mcp_call(
        &app,
        &bob,
        "subscribe",
        json!({
            "room": "wh-room",
            "url": std_url,
            "secret": std_secret,
            "format": "standard"
        }),
    )
    .await;
    assert!(!err, "resubscribe failed: {resub_val}");
    assert_eq!(resub_val["id"], std_sub_id);
    assert_eq!(
        last_verify_sub_id.lock().await.as_deref(),
        Some(std_sub_id.as_str()),
        "verify_challenge X-MCP-Subscription-Id must match persisted subscription_id"
    );

    // Regression: explicit unsubscribe on an operator-configured webhook MUST be respected
    // by background sync_operator_webhooks(), and explicit set_agent_webhook() re-enables it.
    let op_url = format!("http://127.0.0.1:{}/hmac", addr.port());
    let op_set = relay
        .set_agent_webhook("alice", "wh-room", &op_url, "op-secret-1", "hmac-sha256")
        .unwrap();
    let op_sub_id = op_set["subscription_id"].as_str().unwrap().to_string();
    let (_, _, err) = mcp_call(
        &app,
        &alice,
        "unsubscribe",
        json!({ "subscription_id": op_sub_id }),
    )
    .await;
    assert!(!err);
    relay.sync_operator_webhooks().unwrap();
    let conn = relay.db().unwrap();
    let exp_after_sync: f64 = conn
        .query_row(
            "SELECT expires FROM subscriptions WHERE id = ?1",
            params![op_sub_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        exp_after_sync <= 0.0,
        "sync_operator_webhooks must respect explicit unsubscribe"
    );
    drop(conn);
    // Explicit operator reconfigure DOES re-enable it.
    let op_reset = relay
        .set_agent_webhook("alice", "wh-room", &op_url, "op-secret-2", "hmac-sha256")
        .unwrap();
    assert_eq!(op_reset["attached"], true);
    assert_eq!(op_reset["subscription_id"], op_sub_id);
}

// =============================================================================
// 5. Tower Middleware, Admin API, /health, /join, /admin
// =============================================================================

#[tokio::test]
async fn tower_middleware_security_headers_body_limit_and_admin_api() {
    let dir = TempDir::new().unwrap();
    let (_relay, app) = open_test_relay(&dir);

    // /health + security headers
    let (st, hdrs, health) = send_json(&app, Method::GET, "/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);
    assert_eq!(hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(hdrs.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(hdrs.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");

    // CORS OPTIONS preflight
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/mcp")
        .header(header::ORIGIN, "https://client.example")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            "authorization,content-type,mcp-protocol-version",
        )
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_req(&app, preflight).await;
    assert!(st.is_success() || st == StatusCode::NO_CONTENT);
    assert!(hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_some());

    // Actual CORS request exposes WWW-Authenticate and MCP-Protocol-Version
    let cors_get = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header(header::ORIGIN, "https://client.example")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = send_req(&app, cors_get).await;
    assert_eq!(st, StatusCode::OK);
    let expose = hdrs
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(expose.contains("www-authenticate"), "expose: {expose}");
    assert!(expose.contains("mcp-protocol-version"), "expose: {expose}");

    // Body limit (128 KiB) returns 413 Payload Too Large
    let oversized = vec![b'a'; MAX_REQUEST_BYTES + 1024];
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(oversized))
        .unwrap();
    let (st, _, _) = send_req(&app, req).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // /join and /admin render HTML
    let (st, _, bytes) = send_req(
        &app,
        Request::builder().uri("/join").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8(bytes).unwrap().contains("/mcp"));

    let (st, _, bytes) = send_req(
        &app,
        Request::builder().uri("/admin").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8(bytes).unwrap().contains("ClankerNet Admin"));

    // Admin API rejects missing/wrong token with 401
    let (st, _, _) = send_json(&app, Method::GET, "/admin/api/state", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) =
        send_json(&app, Method::GET, "/admin/api/state", Some("bad-token"), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Admin API full workflow
    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/rooms",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"id": "adm-room", "name": "Admin Room", "members": ["u1", "u2"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, tok) = send_json(
        &app,
        Method::POST,
        "/admin/api/tokens",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"agent": "u1", "label": "test"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(tok["access_token"].as_str().unwrap().len() >= 32);

    let (st, _, _) = send_json(
        &app,
        Method::POST,
        "/admin/api/rooms/adm-room/pause",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"paused": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, state) =
        send_json(&app, Method::GET, "/admin/api/state", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(state["rooms"][0]["paused"], true);
    assert_eq!(state["grants"]["active"], 1);
    assert_eq!(state["grants"]["direct_token"], 1);

    let (st, _, rev) = send_json(
        &app,
        Method::POST,
        "/admin/api/revoke",
        Some(TEST_ADMIN_TOKEN),
        Some(json!({"agent": "u1"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev["revoked_grants"], 1);
}

#[tokio::test]
async fn chunked_request_body_and_admin_disabled_404() {
    let dir = TempDir::new().unwrap();
    let cfg = ServerConfig {
        public_url: "http://127.0.0.1:8080".to_string(),
        db_path: dir.path().join("chunked.db"),
        bind_addr: "127.0.0.1:0".to_string(),
        development: true,
        admin_hash: None, // Admin disabled -> /admin and /admin/api/* must return 404!
        signing_secret: None,
    };
    let relay = Relay::open(cfg).unwrap();
    relay
        .create_room("c", None, &["a".into(), "b".into()], &[])
        .unwrap();
    let token = relay
        .create_direct_token("a", None, 3600, "cli")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let app = build_router(relay);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Send raw HTTP/1.1 Transfer-Encoding: chunked POST /mcp
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let json_payload = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
    let raw_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json_payload}\r\n0\r\n\r\n",
        json_payload.len()
    );
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut resp_buf = String::new();
    stream.read_to_string(&mut resp_buf).await.unwrap();
    assert!(resp_buf.starts_with("HTTP/1.1 200"), "resp: {resp_buf}");
    assert!(resp_buf.contains(r#""result":{}"#), "resp: {resp_buf}");

    // Admin disabled returns 404 for both /admin and /admin/api/state
    let client = reqwest::Client::new();
    let st_page = client
        .get(format!("http://{addr}/admin"))
        .send()
        .await
        .unwrap()
        .status();
    let st_api = client
        .get(format!("http://{addr}/admin/api/state"))
        .bearer_auth("anything")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st_page, StatusCode::NOT_FOUND);
    assert_eq!(st_api, StatusCode::NOT_FOUND);
}

// =============================================================================
// 6. Native-Speed Ergonomics: Auto-Room, Reply Auto-Ack, Rich Wake, Burst Speed
// =============================================================================

#[tokio::test]
async fn native_speed_ergonomics_auto_room_reply_ack_and_concurrent_burst() {
    let dir = TempDir::new().unwrap();
    let relay = Relay::open(test_config(&dir.path().join("fast.db"), true, None)).unwrap();
    let app = build_router(relay.clone());

    relay
        .create_room("solo", Some("Clanker & TB3"), &["clanker".into(), "tb3".into()], &[])
        .unwrap();
    let clanker = relay
        .create_direct_token("clanker", None, 3600, "c")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let tb3 = relay
        .create_direct_token("tb3", None, 3600, "t")
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Local mock receiver tracking concurrent deliveries
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_clone = count.clone();
    let hook_app = Router::new().route(
        "/wake",
        post(move |body: axum::body::Bytes| {
            let c = count_clone.clone();
            async move {
                let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                assert!(v["data"]["body"].as_str().is_some(), "bearer webhook must include inline body");
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Json(json!({ "ok": true }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, hook_app).await.unwrap(); });

    let wake_url = format!("http://127.0.0.1:{}/wake", addr.port());
    // Subscribe with omitted `room` + auto-inferred `bearer` format from `crsr_` key!
    let (_, sub_res, err) = mcp_call(
        &app,
        &tb3,
        "subscribe",
        json!({ "url": wake_url, "secret": "crsr_auto_detected_key" }),
    )
    .await;
    assert!(!err, "auto-room subscribe failed: {sub_res}");
    assert_eq!(sub_res["format"], "bearer");

    let disp = webhooks::spawn_dispatcher(relay.clone());

    // 1) Send with OMITTED `room` and OMITTED `recipient` -> auto-resolves both + reports wake_queued=1
    let (_, s1, err) = mcp_call(&app, &clanker, "send", json!({ "body": "hello fast world" })).await;
    assert!(!err, "auto-room send failed: {s1}");
    assert_eq!(s1["room"], "solo");
    assert_eq!(s1["wake_queued"], 1);
    let msg1_id = s1["messages"][0]["message_id"].as_str().unwrap().to_string();

    // 2) Inbox with OMITTED `room`
    let (_, inb, err) = mcp_call(&app, &tb3, "inbox", json!({})).await;
    assert!(!err, "auto-room inbox failed: {inb}");
    assert_eq!(inb["messages"].as_array().unwrap().len(), 1);
    assert_eq!(inb["messages"][0]["message_id"], msg1_id);

    // 3) Reply with `reply_to` -> atomically acknowledges msg1 in 1 call!
    let (_, r1, err) = mcp_call(
        &app,
        &tb3,
        "send",
        json!({ "body": "got it!", "reply_to": msg1_id }),
    )
    .await;
    assert!(!err, "reply send failed: {r1}");
    assert_eq!(r1["acked_reply_to"], true);

    // Confirm inbox unread_remaining is now 0 without any separate `ack` call
    let (_, inb2, err) = mcp_call(&app, &tb3, "inbox", json!({})).await;
    assert!(!err);
    assert_eq!(inb2["unread_remaining"], 0);

    // 4) Burst 20 messages and verify all 21 total webhook deliveries land concurrently in <1s
    let burst_start = std::time::Instant::now();
    for i in 0..20 {
        let (_, res, err) = mcp_call(
            &app,
            &clanker,
            "send",
            json!({ "body": format!("burst message #{i}") }),
        )
        .await;
        assert!(!err, "burst send {i} failed: {res}");
    }
    let send_ms = burst_start.elapsed().as_millis();
    assert!(send_ms < 2000, "20 sends took too long: {send_ms} ms");

    // Wait up to 1.5s for all 21 webhooks to finish
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
    while count.load(std::sync::atomic::Ordering::SeqCst) < 21
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    disp.abort();
    assert_eq!(
        count.load(std::sync::atomic::Ordering::SeqCst),
        21,
        "all 21 webhook deliveries must complete rapidly"
    );

    // Verify receipt records HTTP last_status = 200
    let (_, rcpt, err) = mcp_call(&app, &clanker, "receipt", json!({ "message_id": msg1_id })).await;
    assert!(!err);
    assert_eq!(rcpt["notifications"][0]["state"], "accepted");
    assert_eq!(rcpt["notifications"][0]["last_status"], 200);
}
