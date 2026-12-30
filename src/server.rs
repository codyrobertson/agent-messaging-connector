use std::time::{Duration, Instant};

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::{limit::ConcurrencyLimitLayer, ServiceBuilder};
use tower_http::{
    cors::{Any, CorsLayer},
    limit::RequestBodyLimitLayer,
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

use crate::{
    crypto, mcp, oauth,
    relay::Relay,
    types::{ApiError, ServerConfig, DEFAULT_INVITE_TTL, DEFAULT_TOKEN_TTL, MAX_REQUEST_BYTES},
    ui, webhooks, VERSION,
};

pub fn build_router(relay: Relay) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::HeaderName::from_static("mcp-protocol-version"),
        ])
        .expose_headers([
            header::WWW_AUTHENTICATE,
            header::HeaderName::from_static("mcp-protocol-version"),
        ]);

    let trace = TraceLayer::new_for_http().make_span_with(|req: &http::Request<_>| {
        // Log method and path only — never query strings, Authorization headers, or secrets.
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path(),
        )
    });

    let middleware = ServiceBuilder::new()
        .layer(trace)
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(ConcurrencyLimitLayer::new(128))
        .layer(cors)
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
        ));

    Router::new()
        .route("/health", get(health))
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
        .route("/mcp", post(mcp::handle_post).get(mcp::handle_get))
        .route("/join", get(join_page))
        .route("/admin", get(admin_page))
        .route("/admin/api/state", get(admin_state))
        .route("/admin/api/agents", post(admin_upsert_agent))
        .route("/admin/api/rooms", post(admin_create_room))
        .route("/admin/api/rooms/{room}/members", post(admin_add_member))
        .route("/admin/api/rooms/{room}/pause", post(admin_pause_room))
        .route("/admin/api/invites", post(admin_create_invite))
        .route("/admin/api/tokens", post(admin_create_token))
        .route("/admin/api/webhooks", post(admin_set_webhook))
        .route("/admin/api/webhooks/test", post(admin_test_webhook))
        .route("/admin/api/revoke", post(admin_revoke))
        // Legacy convenience aliases
        .route("/admin/invite", post(admin_create_invite))
        .route("/admin/revoke", post(admin_revoke))
        .layer(middleware)
        .with_state(relay)
}

pub async fn serve(config: ServerConfig) -> Result<(), ApiError> {
    let relay = Relay::open(config.clone())?;
    bootstrap_legacy_env(&relay)?;

    let dispatcher = webhooks::spawn_dispatcher(relay.clone());
    let retention_task = spawn_retention_if_configured(relay.clone());

    let listener = TcpListener::bind(&config.bind_addr)
        .await
        .map_err(|e| ApiError::internal(format!("failed to bind {}: {e}", config.bind_addr)))?;

    tracing::info!(
        bind = %config.bind_addr,
        public_url = %config.public_url,
        development = config.development,
        admin_enabled = relay.has_admin(),
        version = VERSION,
        "clankernet listening"
    );

    let app = build_router(relay);
    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    dispatcher.abort();
    if let Some(handle) = retention_task {
        handle.abort();
    }

    serve_result.map_err(|e| ApiError::internal(format!("server error: {e}")))
}

fn bootstrap_legacy_env(relay: &Relay) -> Result<(), ApiError> {
    if let Ok(hash) = std::env::var("CLANKER_HOST_INVITE_HASH") {
        let h = hash.trim();
        if !h.is_empty() {
            relay.bootstrap_invite_hash("clanker", h, DEFAULT_INVITE_TTL)?;
            tracing::info!("bootstrapped legacy invite hash for clanker");
        }
    }
    if let Ok(hash) = std::env::var("CLANKER_GROK_INVITE_HASH") {
        let h = hash.trim();
        if !h.is_empty() {
            relay.bootstrap_invite_hash("theobert-matthews-iii", h, DEFAULT_INVITE_TTL)?;
            tracing::info!("bootstrapped legacy invite hash for theobert-matthews-iii");
        }
    }
    if let (Ok(url), Ok(secret)) = (
        std::env::var("GROK_WAKE_URL"),
        std::env::var("GROK_WAKE_SECRET"),
    ) {
        let url = url.trim();
        let secret = secret.trim();
        if !url.is_empty() && !secret.is_empty() {
            relay.set_agent_webhook(
                "theobert-matthews-iii",
                "clanker-theobert",
                url,
                secret,
                "auto",
            )?;
            tracing::info!("configured legacy GROK_WAKE webhook for theobert-matthews-iii");
        }
    }
    Ok(())
}

fn spawn_retention_if_configured(relay: Relay) -> Option<tokio::task::JoinHandle<()>> {
    let raw = std::env::var("CLANKER_RETENTION_DAYS").ok()?;
    let days: i64 = raw.trim().parse().ok()?;
    if days <= 0 {
        return None;
    }
    tracing::info!(days, "enabling periodic retention sweep");
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600 * 6));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match relay.retention_sweep(days, true) {
                Ok(report) => tracing::info!(?report, "retention sweep completed"),
                Err(err) => tracing::warn!(error = %err, "retention sweep failed"),
            }
        }
    }))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}

async fn health(State(relay): State<Relay>) -> Response {
    match relay.health_check() {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "version": VERSION })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "ok": false, "version": VERSION })),
            )
                .into_response()
        }
    }
}

async fn join_page(State(relay): State<Relay>) -> Html<String> {
    Html(ui::render_join_page(relay.public_url()))
}

async fn admin_page(State(relay): State<Relay>) -> Result<Html<String>, ApiError> {
    if !relay.has_admin() {
        return Err(ApiError::not_found("not_found", "admin interface is disabled"));
    }
    Ok(Html(ui::render_admin_page(relay.public_url())))
}

fn require_admin(relay: &Relay, headers: &HeaderMap) -> Result<(), ApiError> {
    if !relay.has_admin() {
        return Err(ApiError::not_found("not_found", "admin API is disabled"));
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth
        .split_once(' ')
        .and_then(|(scheme, tok)| {
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(tok.trim())
            } else {
                None
            }
        })
        .unwrap_or("");
    if token.is_empty() {
        return Err(ApiError::unauthorized("unauthorized", "missing admin bearer token"));
    }
    relay.verify_admin(token)?;
    Ok(())
}

async fn admin_state(
    State(relay): State<Relay>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    Ok(Json(relay.admin_state()?))
}

#[derive(Deserialize)]
struct UpsertAgentBody {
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
    Json(body): Json<UpsertAgentBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&relay, &headers)?;
    let res = relay.upsert_agent(
        &body.id,
        body.name.as_deref(),
        body.scopes,
        body.callback_origins,
    )?;
    Ok((StatusCode::OK, Json(serde_json::to_value(res).unwrap_or_else(|_| json!({"ok": true})))))
}

#[derive(Deserialize)]
struct CreateRoomBody {
    id: String,
    #[serde(default)]
    name: Option<String>,
    members: Vec<String>,
    #[serde(default)]
    broadcast: Vec<String>,
}

async fn admin_create_room(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<CreateRoomBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&relay, &headers)?;
    let res = relay.create_room(&body.id, body.name.as_deref(), &body.members, &body.broadcast)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(res).unwrap_or_else(|_| json!({"ok": true}))),
    ))
}

#[derive(Deserialize)]
struct AddMemberBody {
    agent: String,
    #[serde(default)]
    can_broadcast: bool,
}

async fn admin_add_member(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Path(room): Path<String>,
    Json(body): Json<AddMemberBody>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    relay.add_member(&room, &body.agent, body.can_broadcast)?;
    Ok(Json(json!({
        "ok": true,
        "room": room,
        "agent": body.agent,
        "can_broadcast": body.can_broadcast,
    })))
}

#[derive(Deserialize)]
struct PauseRoomBody {
    paused: bool,
}

async fn admin_pause_room(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Path(room): Path<String>,
    Json(body): Json<PauseRoomBody>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    relay.set_paused(&room, body.paused)?;
    Ok(Json(json!({ "ok": true, "room": room, "paused": body.paused })))
}

#[derive(Deserialize)]
struct CreateInviteBody {
    agent: String,
    #[serde(default)]
    ttl: Option<i64>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

async fn admin_create_invite(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<CreateInviteBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&relay, &headers)?;
    let ttl = body.ttl.unwrap_or(DEFAULT_INVITE_TTL);
    let res = relay.create_invite(&body.agent, body.scopes, ttl)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(res).unwrap_or_else(|_| json!({"ok": true}))),
    ))
}

#[derive(Deserialize)]
struct CreateTokenBody {
    agent: String,
    #[serde(default)]
    ttl: Option<i64>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

async fn admin_create_token(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<CreateTokenBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&relay, &headers)?;
    let ttl = body.ttl.unwrap_or(DEFAULT_TOKEN_TTL);
    let label = body.label.as_deref().unwrap_or("");
    let res = relay.create_direct_token(&body.agent, body.scopes, ttl, label)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(res).unwrap_or_else(|_| json!({"ok": true}))),
    ))
}

#[derive(Deserialize)]
struct SetWebhookBody {
    agent: String,
    room: String,
    url: String,
    secret: String,
    #[serde(default = "default_webhook_format")]
    format: String,
}

fn default_webhook_format() -> String {
    "auto".to_string()
}

async fn admin_set_webhook(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<SetWebhookBody>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    webhooks::validate_egress_url(&body.url, relay.development()).await?;
    let res = relay.set_agent_webhook(&body.agent, &body.room, &body.url, &body.secret, &body.format)?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct TestWebhookBody {
    agent: String,
    room: String,
}

async fn admin_test_webhook(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<TestWebhookBody>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    let (sub_id, url, secret, format) = relay.lookup_active_webhook(&body.agent, &body.room)?;
    let event_id = format!("test_{}", crypto::fresh_token());
    let payload = json!({
        "eventId": event_id,
        "timestamp": crypto::format_rfc3339_utc(crypto::now_secs()),
        "cursor": Value::Null,
        "name": "webhook.test",
        "data": {
            "room": body.room,
            "agent": body.agent,
            "message": "ClankerNet webhook connectivity test"
        }
    });
    let started = Instant::now();
    let res = webhooks::send_webhook(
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
    match res {
        Ok((status, _)) => Ok(Json(json!({
            "ok": (200..300).contains(&status),
            "http_status": status,
            "format": format,
            "url": url,
            "latency_ms": latency_ms,
        }))),
        Err(err) => Ok(Json(json!({
            "ok": false,
            "http_status": 0,
            "error": err.description,
            "format": format,
            "url": url,
            "latency_ms": latency_ms,
        }))),
    }
}

#[derive(Deserialize)]
struct RevokeBody {
    agent: String,
}

async fn admin_revoke(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> Result<Json<Value>, ApiError> {
    require_admin(&relay, &headers)?;
    let res = relay.revoke_agent(&body.agent)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_else(|_| json!({"ok": true, "agent": body.agent}))))
}
