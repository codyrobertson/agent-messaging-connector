use std::fmt;
use std::path::PathBuf;

use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SCOPES: &[&str] = &["messages:read", "messages:send", "events:subscribe"];
pub const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
];
pub const DEFAULT_MCP_VERSION: &str = "2025-11-25";

pub const MAX_BODY_BYTES: usize = 32 * 1024;
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;
pub const RATE_LIMIT_MSGS_PER_MIN: i64 = 120;
pub const MAX_SUBSCRIPTIONS_PER_AGENT: i64 = 16;

pub const ACCESS_TOKEN_TTL: i64 = 3600;
pub const REFRESH_TOKEN_TTL: i64 = 2_592_000; // 30 days
pub const DEFAULT_TOKEN_TTL: i64 = 7_776_000; // 90 days
pub const DEFAULT_INVITE_TTL: i64 = 86_400; // 24 hours
pub const AUTH_CODE_TTL: i64 = 300;
pub const OAUTH_REQ_TTL: i64 = 600;
pub const ADMIN_SESSION_TTL: i64 = 43_200; // 12 hours

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub public_url: String,
    pub database_url: String,
    pub sqlite_path: Option<PathBuf>,
    pub bind_addr: String,
    pub development: bool,
    pub admin_hash: Option<String>,
    pub signing_secret: Option<String>,
    pub master_key: Option<String>,
    pub alert_webhook_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthGrant {
    pub grant_id: String,
    pub agent: String,
    pub agent_name: String,
    pub scopes: Vec<String>,
    pub client: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub callback_origins: Vec<String>,
    pub created: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomRecord {
    pub id: String,
    pub name: String,
    pub paused: bool,
    pub created: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberSummary {
    pub id: String,
    pub name: String,
    pub can_broadcast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerWakeHealth {
    pub agent: String,
    pub has_wake: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_latency_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomView {
    pub id: String,
    pub name: String,
    pub members: Vec<MemberSummary>,
    pub unread_count: i64,
    pub broadcast_allowed: bool,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_wake_health: Vec<PeerWakeHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub redirect_uris: Vec<String>,
    pub auth_method: String,
    pub secret_hash: Option<String>,
    pub created: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentMessageRef {
    pub message_id: String,
    pub seq: i64,
    pub recipient: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResult {
    pub room: String,
    pub messages: Vec<SentMessageRef>,
    pub wake_queued: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_reply_to: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageItem {
    pub seq: i64,
    pub message_id: String,
    pub room: String,
    pub sender: String,
    pub sender_name: String,
    pub recipient: String,
    pub body: String,
    pub created: f64,
    pub acknowledged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replied_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_latency_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxResult {
    pub room: String,
    pub messages: Vec<MessageItem>,
    pub unread_remaining: i64,
    pub next_cursor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckResult {
    pub acknowledged: usize,
    pub message_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryStatus {
    pub event_id: String,
    pub state: String,
    pub attempts: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptResult {
    pub message_id: String,
    pub sent_at: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replied_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_latency_ms: Option<i64>,
    pub notifications: Vec<DeliveryStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionResult {
    pub id: String,
    pub expires_in: i64,
    pub expires_at: f64,
    pub format: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextMessage {
    pub seq: i64,
    pub message_id: String,
    pub sender: String,
    pub sender_name: String,
    pub body: String,
    pub created: f64,
}

#[derive(Debug, Clone)]
pub struct PendingDelivery {
    pub id: String,
    pub lease: String,
    pub subscription_id: String,
    pub message_id: String,
    pub room: String,
    pub sender: String,
    pub sender_name: String,
    pub recipient: String,
    pub body: String,
    pub reply_to: Option<String>,
    pub seq: i64,
    pub created: f64,
    pub attempts: i64,
    pub url: String,
    pub secret: String,
    pub previous_secret: Option<String>,
    pub format: String,
    pub allowed: bool,
    pub sub_expires: f64,
    pub recent_context: Vec<ContextMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadLetterItem {
    pub id: String,
    pub subscription_id: String,
    pub agent: String,
    pub room: String,
    pub message_id: String,
    pub url: String,
    pub format: String,
    pub attempts: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created: f64,
    pub due: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardSummary {
    pub id: String,
    pub name: String,
    pub goal: String,
    pub wakes_paused: bool,
    pub open_tasks: i64,
    pub active_tasks: i64,
    pub member_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardAgentView {
    pub id: String,
    pub name: String,
    pub harness: String,
    pub aliases: Vec<String>,
    pub can_broadcast: bool,
    pub has_wake: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_latency_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_task_num: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_task_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presence_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presence_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPresence {
    pub board_id: String,
    pub agent: String,
    pub state: String,
    pub detail: String,
    pub updated_at: f64,
    pub expires_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardSession {
    pub id: String,
    pub kind: String, // "swarm" | "thread"
    pub title: String,
    pub run_state: String, // "running" | "idle" | "cancelling"
    #[serde(default)]
    pub worker_count: i64,
    #[serde(default)]
    pub active_workers: i64,
    #[serde(default)]
    pub bridged: bool,
    #[serde(default)]
    pub attached: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardSpawn {
    pub id: String,
    pub board_id: String,
    pub requested_by: String,
    pub target: String,
    pub mode: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_num: Option<i32>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_summary: Option<String>,
    pub created_at: f64,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardTask {
    pub id: String,
    pub board_id: String,
    pub num: i32,
    pub title: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub version: i64,
    pub created_by: String,
    pub created_at: f64,
    pub updated_at: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardWakeBadge {
    pub agent: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardPost {
    pub seq: i64,
    pub id: String,
    pub board_id: String,
    pub author: String,
    pub author_name: String,
    pub author_harness: String,
    pub body: String,
    pub mentions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_num: Option<i32>,
    pub created: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wakes: Vec<BoardWakeBadge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardSnapshot {
    pub board: String,
    pub name: String,
    pub goal: String,
    pub wakes_paused: bool,
    pub approval_required: bool,
    pub mac_runner_online: bool,
    pub remote_runner_configured: bool,
    pub agents: Vec<BoardAgentView>,
    pub tasks: Vec<BoardTask>,
    pub posts: Vec<BoardPost>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spawns: Vec<BoardSpawn>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<BoardSession>,
    pub next_seq: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardPostResult {
    pub post: BoardPost,
    pub woken: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeEvent {
    pub kind: String,
    pub event_id: String,
    pub room: String,
    pub message_id: String,
    pub seq: i64,
    pub sender: String,
    pub sender_name: String,
    pub recipient: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub created: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub description: String,
    pub www_authenticate: Option<String>,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        code: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            description: description.into(),
            www_authenticate: None,
        }
    }

    pub fn bad_request(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, description)
    }

    pub fn unauthorized(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, description)
    }

    pub fn invalid_client_missing() -> Self {
        Self::unauthorized("invalid_client", "missing client_id")
    }

    pub fn forbidden(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, description)
    }

    pub fn not_found(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, description)
    }

    pub fn conflict(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, description)
    }

    pub fn too_many_requests(description: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", description)
    }

    pub fn internal(description: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            description,
        )
    }

    pub fn with_www_authenticate(mut self, header_value: String) -> Self {
        self.www_authenticate = Some(header_value);
        self
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.description)
    }
}

impl std::error::Error for ApiError {}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "postgres error");
        ApiError::internal("database operation failed")
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(err: rusqlite::Error) -> Self {
        tracing::error!(error = %err, "sqlite migration error");
        ApiError::internal("sqlite migration failed")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.code,
            "error_description": self.description,
        }));
        let mut response = (self.status, body).into_response();
        if let Some(www) = self.www_authenticate {
            if let Ok(val) = HeaderValue::from_str(&www) {
                response.headers_mut().insert(header::WWW_AUTHENTICATE, val);
            }
        }
        response
    }
}
