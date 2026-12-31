use std::collections::HashMap;
use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Redirect, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt as _;
use tower::ServiceBuilder;
use tower_http::{
    compression::CompressionLayer,
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

use crate::crypto;
use crate::mcp;
use crate::oauth;
use crate::relay::Relay;
use crate::types::{
    ApiError, ServerConfig, ADMIN_SESSION_TTL, DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL,
    MAX_REQUEST_BYTES,
};
use crate::ui;
use crate::webhooks;

const REQUEST_TIMEOUT_SECS: u64 = 30;
const ADMIN_COOKIE_NAME: &str = "clankernet_admin";

pub fn build_router(relay: Relay) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::HeaderName::from_static("mcp-protocol-version"),
            header::HeaderName::from_static("mcp-session-id"),
        ])
        .expose_headers([
            header::WWW_AUTHENTICATE,
            header::HeaderName::from_static("mcp-protocol-version"),
        ]);

    let middleware = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(CompressionLayer::new())
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(cors);

    let api_routes = Router::new()
        .route("/", get(|| async { Redirect::temporary("/join") }))
        .route("/join", get(join_page))
        .route("/health", get(health))
        .route("/mcp", post(mcp::mcp_post).get(mcp::mcp_get).delete(mcp::mcp_delete))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server_metadata),
        )
        .route("/oauth/register", post(oauth::register_client))
        .route(
            "/oauth/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/revoke", post(oauth::revoke))
        .route("/admin", get(admin_page))
        .route("/admin/api/login", post(admin_login))
        .route("/admin/api/logout", post(admin_logout))
        .route("/admin/api/state", get(admin_state))
        .route("/admin/api/doctor", get(admin_doctor))
        .route("/admin/api/agents", post(admin_upsert_agent))
        .route("/admin/api/presets/agent", post(admin_agent_preset))
        .route("/admin/api/rooms", post(admin_create_room))
        .route("/admin/api/rooms/{id}/members", post(admin_add_member))
        .route(
            "/admin/api/rooms/{id}/members/{agent}",
            delete(admin_remove_member),
        )
        .route("/admin/api/rooms/{id}/pause", post(admin_pause_room))
        .route("/admin/api/invites", post(admin_create_invite))
        .route("/admin/api/tokens", post(admin_create_token))
        .route("/admin/api/webhooks", post(admin_set_webhook))
        .route("/admin/api/webhooks/test", post(admin_test_webhook))
        .route("/admin/api/dead-letters", get(admin_dead_letters))
        .route("/admin/api/dead-letters/{id}/replay", post(admin_replay_dead_letter))
        .route("/admin/api/revoke", post(admin_revoke))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(REQUEST_TIMEOUT_SECS),
        ));

    // SSE stream `/events` is mounted outside the 30s request timeout so connections stay alive!
    let sse_routes = Router::new().route("/events", get(events_sse));

    Router::new()
        .merge(api_routes)
        .merge(sse_routes)
        .layer(middleware)
        .with_state(relay)
}

pub async fn serve(config: ServerConfig) -> Result<(), ApiError> {
    let bind_addr = config.bind_addr.clone();
    let relay = Relay::open(config).await?;
    apply_env_bootstrap(&relay).await;

    let listener_handle = webhooks::spawn_pg_listener(relay.clone());
    let dispatcher_handle = webhooks::spawn_dispatcher(relay.clone());
    let app = build_router(relay.clone());

    let listener = TcpListener::bind(&bind_addr).await.map_err(|e| {
        ApiError::internal(format!("failed to bind TCP listener on {bind_addr}: {e}"))
    })?;
    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);

    tracing::info!(
        version = crate::VERSION,
        addr = %actual_addr,
        public_url = %relay.public_url(),
        storage = "postgres",
        stateless = true,
        admin_enabled = relay.has_admin(),
        "ClankerNet v3 relay listening"
    );

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    dispatcher_handle.abort();
    listener_handle.abort();

    result.map_err(|e| ApiError::internal(format!("HTTP server exited with error: {e}")))
}

async fn apply_env_bootstrap(relay: &Relay) {
    for (env_var, agent_id) in [
        ("CLANKER_HOST_INVITE_HASH", "clanker"),
        ("CLANKER_GROK_INVITE_HASH", "theobert-matthews-iii"),
    ] {
        if let Ok(hash) = std::env::var(env_var) {
            let trimmed = hash.trim();
            if !trimmed.is_empty() {
                match relay
                    .bootstrap_invite_hash(agent_id, trimmed, DEFAULT_INVITE_TTL)
                    .await
                {
                    Ok(()) => tracing::info!(agent = agent_id, env = env_var, "applied bootstrap invite hash"),
                    Err(err) => tracing::warn!(agent = agent_id, env = env_var, error = %err, "failed to apply bootstrap invite hash"),
                }
            }
        }
    }

    if let (Ok(url), Ok(secret)) = (
        std::env::var("GROK_WAKE_URL"),
        std::env::var("GROK_WAKE_SECRET"),
    ) {
        let u = url.trim();
        let s = secret.trim();
        if !u.is_empty() && !s.is_empty() {
            let agent = std::env::var("GROK_WAKE_AGENT")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "theobert-matthews-iii".to_string());
            let room = std::env::var("GROK_WAKE_ROOM")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "clanker-theobert".to_string());
            let format = std::env::var("GROK_WAKE_FORMAT")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "auto".to_string());
            match relay.set_agent_webhook(&agent, &room, u, s, &format).await {
                Ok(_) => tracing::info!(agent = %agent, room = %room, "configured env operator webhook (encrypted at rest)"),
                Err(err) => tracing::warn!(agent = %agent, room = %room, error = %err, "failed configuring GROK_WAKE_URL webhook"),
            }
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT; shutting down"),
        _ = terminate => tracing::info!("received SIGTERM; shutting down"),
    }
}

// -----------------------------------------------------------------------------
// Public & SSE Endpoints
// -----------------------------------------------------------------------------

async fn join_page(State(relay): State<Relay>) -> Html<String> {
    Html(ui::render_join_page(relay.public_url()))
}

async fn health(State(relay): State<Relay>) -> Result<Json<Value>, ApiError> {
    relay.health_check().await?;
    Ok(Json(json!({
        "ok": true,
        "version": crate::VERSION,
        "storage": "postgres",
        "stateless": true,
    })))
}

/// Persistent Server-Sent Events wake stream (`GET /events`).
///
/// - Agent Bearer token (`messages:read`): receives live `message.created` events addressed to that agent.
/// - Admin Bearer token / Admin session cookie: receives all room messages and wake delivery events (for `clankernet tail`).
async fn events_sse(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let room_filter = params
        .get("room")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let agent_filter: Option<String> = if verify_admin_request(&relay, &headers).is_ok() {
        None // Admin sees all events across rooms
    } else {
        let token = extract_bearer_token(&headers).ok_or_else(|| {
            ApiError::unauthorized("invalid_token", "missing Bearer access token")
        })?;
        let grant = relay.authenticate(token, Some("messages:read")).await?;
        Some(grant.agent)
    };

    let rx = relay.subscribe_sse();
    let stream = BroadcastStream::new(rx).filter_map(move |item| {
        let evt = item.ok()?;
        if let Some(ref rf) = room_filter {
            if &evt.room != rf {
                return None;
            }
        }
        if let Some(ref af) = agent_filter {
            if evt.kind != "message.created" || &evt.recipient != af {
                return None;
            }
        }
        let data = serde_json::to_string(&evt).ok()?;
        Some(Ok::<Event, Infallible>(
            Event::default().event(evt.kind).id(evt.event_id).data(data),
        ))
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    ))
}

// -----------------------------------------------------------------------------
// Admin Auth (Bearer Header OR Signed HttpOnly Session Cookie)
// -----------------------------------------------------------------------------

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            let (scheme, tok) = raw.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                let t = tok.trim();
                if !t.is_empty() {
                    return Some(t);
                }
            }
            None
        })
}

fn extract_admin_cookie(headers: &HeaderMap) -> Option<String> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else { continue };
        for part in raw.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            if k.trim() == ADMIN_COOKIE_NAME {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn verify_admin_request(relay: &Relay, headers: &HeaderMap) -> Result<(), ApiError> {
    if !relay.has_admin() {
        return Err(ApiError::not_found(
            "admin_disabled",
            "admin interface is disabled",
        ));
    }
    if let Some(tok) = extract_bearer_token(headers) {
        return relay.verify_admin(tok);
    }
    if let Some(cookie) = extract_admin_cookie(headers) {
        if relay.verify_admin_cookie(&cookie) {
            return Ok(());
        }
    }
    Err(ApiError::unauthorized(
        "invalid_token",
        "missing or invalid admin authentication",
    ))
}

async fn admin_page(State(relay): State<Relay>) -> Result<Html<String>, ApiError> {
    if !relay.has_admin() {
        return Err(ApiError::not_found(
            "admin_disabled",
            "admin interface is disabled (set CLANKER_ADMIN_TOKEN or CLANKER_ADMIN_HASH)",
        ));
    }
    Ok(Html(ui::render_admin_page(relay.public_url())))
}

#[derive(Deserialize)]
struct AdminLoginReq {
    token: String,
}

async fn admin_login(
    State(relay): State<Relay>,
    Json(req): Json<AdminLoginReq>,
) -> Result<Response, ApiError> {
    relay.verify_admin(&req.token)?;
    let cookie_val = relay.issue_admin_cookie()?;
    let secure = if relay.public_url().starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let set_cookie = format!(
        "{ADMIN_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ADMIN_SESSION_TTL}{secure}"
    );
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn admin_logout(State(relay): State<Relay>) -> Response {
    let secure = if relay.public_url().starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let clear = format!("{ADMIN_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}");
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn admin_state(
    State(relay): State<Relay>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    Ok(Json(relay.admin_state().await?))
}

async fn admin_doctor(
    State(relay): State<Relay>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    Ok(Json(relay.doctor_report().await?))
}

#[derive(Deserialize)]
struct UpsertAgentReq {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    callback_origins: Option<Vec<String>>,
}

async fn admin_upsert_agent(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<UpsertAgentReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let rec = relay
        .upsert_agent(
            req.id.trim(),
            req.name.as_deref(),
            req.scopes,
            req.callback_origins,
        )
        .await?;
    Ok(Json(serde_json::to_value(rec).unwrap_or_else(|_| json!({}))))
}

#[derive(Deserialize)]
struct AgentPresetReq {
    preset: String,
    agent: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    room: Option<String>,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    webhook_secret: Option<String>,
}

async fn admin_agent_preset(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<AgentPresetReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    if let Some(ref url) = req.webhook_url {
        if !url.trim().is_empty() {
            webhooks::validate_egress_url(url.trim(), relay.development()).await?;
        }
    }
    let res = relay
        .create_agent_preset(
            &req.preset,
            req.agent.trim(),
            req.name.as_deref(),
            req.room.as_deref(),
            req.webhook_url.as_deref(),
            req.webhook_secret.as_deref(),
        )
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct CreateRoomReq {
    id: String,
    #[serde(default)]
    name: Option<String>,
    members: Vec<String>,
    #[serde(default)]
    broadcast_senders: Vec<String>,
}

async fn admin_create_room(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<CreateRoomReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let rec = relay
        .create_room(
            req.id.trim(),
            req.name.as_deref(),
            &req.members,
            &req.broadcast_senders,
        )
        .await?;
    Ok(Json(serde_json::to_value(rec).unwrap_or_else(|_| json!({}))))
}

#[derive(Deserialize)]
struct AddMemberReq {
    agent: String,
    #[serde(default)]
    can_broadcast: bool,
}

async fn admin_add_member(
    State(relay): State<Relay>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    Json(req): Json<AddMemberReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    relay
        .add_member(&room_id, req.agent.trim(), req.can_broadcast)
        .await?;
    Ok(Json(json!({
        "ok": true,
        "room": room_id,
        "agent": req.agent.trim(),
        "can_broadcast": req.can_broadcast,
    })))
}

async fn admin_remove_member(
    State(relay): State<Relay>,
    headers: HeaderMap,
    AxumPath((room_id, agent_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    relay.remove_member(&room_id, &agent_id).await?;
    Ok(Json(json!({
        "ok": true,
        "room": room_id,
        "agent": agent_id,
    })))
}

#[derive(Deserialize)]
struct PauseRoomReq {
    paused: bool,
}

async fn admin_pause_room(
    State(relay): State<Relay>,
    headers: HeaderMap,
    AxumPath(room_id): AxumPath<String>,
    Json(req): Json<PauseRoomReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    relay.set_paused(&room_id, req.paused).await?;
    Ok(Json(json!({
        "ok": true,
        "room": room_id,
        "paused": req.paused,
    })))
}

#[derive(Deserialize)]
struct CreateInviteReq {
    agent: String,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ttl: Option<i64>,
}

async fn admin_create_invite(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let res = relay
        .create_invite(
            req.agent.trim(),
            req.scopes,
            req.ttl.unwrap_or(DEFAULT_INVITE_TTL),
        )
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct CreateTokenReq {
    agent: String,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ttl: Option<i64>,
    #[serde(default)]
    label: Option<String>,
}

async fn admin_create_token(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let res = relay
        .create_direct_token(
            req.agent.trim(),
            req.scopes,
            req.ttl.unwrap_or(DEFAULT_TOKEN_TTL),
            req.label.as_deref().unwrap_or(""),
        )
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct SetWebhookReq {
    agent: String,
    room: String,
    url: String,
    secret: String,
    #[serde(default)]
    format: Option<String>,
}

async fn admin_set_webhook(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<SetWebhookReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    webhooks::validate_egress_url(req.url.trim(), relay.development()).await?;
    let res = relay
        .set_agent_webhook(
            req.agent.trim(),
            req.room.trim(),
            req.url.trim(),
            &req.secret,
            req.format.as_deref().unwrap_or("auto"),
        )
        .await?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct TestWebhookReq {
    agent: String,
    room: String,
}

async fn admin_test_webhook(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<TestWebhookReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let (sub_id, url, secret, format) = relay
        .lookup_active_webhook(req.agent.trim(), req.room.trim())
        .await?;

    let event_id = format!("test_{}", crypto::fresh_token());
    let mut data = json!({
        "message_id": format!("msg_test_{}", crypto::fresh_token()),
        "room": req.room.trim(),
        "sender": "clankernet-test",
        "seq": 0,
    });
    if format != "standard" {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("sender_name".to_string(), json!("ClankerNet Test"));
            obj.insert(
                "body".to_string(),
                json!("ClankerNet v3 webhook connectivity test — ignore this probe."),
            );
        }
    }
    let payload = json!({
        "eventId": event_id,
        "timestamp": crypto::format_rfc3339_utc(crypto::now_secs()),
        "cursor": Value::Null,
        "name": "message.created",
        "data": data,
    });

    let started = Instant::now();
    let result = webhooks::send_webhook(
        relay.egress_client(),
        &url,
        &secret,
        None,
        &sub_id,
        &event_id,
        &payload,
        &format,
        relay.development(),
    )
    .await;
    let latency_ms = started.elapsed().as_millis() as u64;

    match result {
        Ok((status, _)) => Ok(Json(json!({
            "ok": (200..300).contains(&status),
            "http_status": status,
            "latency_ms": latency_ms,
            "format": format,
            "subscription_id": sub_id,
        }))),
        Err(err) => Ok(Json(json!({
            "ok": false,
            "http_status": 0,
            "latency_ms": latency_ms,
            "format": format,
            "subscription_id": sub_id,
            "error": err.description,
        }))),
    }
}

async fn admin_dead_letters(
    State(relay): State<Relay>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    let items = relay.list_dead_letters(100).await?;
    Ok(Json(json!({ "dead_letters": items })))
}

async fn admin_replay_dead_letter(
    State(relay): State<Relay>,
    headers: HeaderMap,
    AxumPath(delivery_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    Ok(Json(relay.replay_dead_letter(&delivery_id).await?))
}

#[derive(Deserialize)]
struct RevokeReq {
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    grant_id: Option<String>,
}

async fn admin_revoke(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<RevokeReq>,
) -> Result<Json<Value>, ApiError> {
    verify_admin_request(&relay, &headers)?;
    if let Some(ref gid) = req.grant_id {
        let trimmed = gid.trim();
        if !trimmed.is_empty() {
            relay.revoke_grant(trimmed).await?;
            return Ok(Json(json!({ "ok": true, "revoked_grant": trimmed })));
        }
    }
    if let Some(ref agent) = req.agent {
        let trimmed = agent.trim();
        if !trimmed.is_empty() {
            let res = relay.revoke_agent(trimmed).await?;
            return Ok(Json(res));
        }
    }
    Err(ApiError::bad_request(
        "invalid_request",
        "provide 'agent' or 'grant_id' to revoke",
    ))
}
