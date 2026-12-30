use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SCOPES: &[&str] = &["messages:read", "messages:send", "events:subscribe"];
pub const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
pub const DEFAULT_MCP_VERSION: &str = "2025-11-25";
pub const MAX_BODY_BYTES: usize = 65_536; // 64 KiB
pub const MAX_REQUEST_BYTES: usize = 131_072; // 128 KiB
pub const DEFAULT_INVITE_TTL: i64 = 86_400; // 24 hours
pub const DEFAULT_TOKEN_TTL: i64 = 7_776_000; // 90 days
pub const ACCESS_TOKEN_TTL: i64 = 3_600; // 1 hour
pub const REFRESH_TOKEN_TTL: i64 = 2_592_000; // 30 days
pub const AUTH_CODE_TTL: i64 = 120; // 2 minutes
pub const OAUTH_REQ_TTL: i64 = 600; // 10 minutes
pub const MAX_SUBSCRIPTIONS_PER_AGENT: i64 = 20;
pub const RATE_LIMIT_MSGS_PER_MIN: i64 = 100;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub description: String,
    pub www_authenticate: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            code,
            description: description.into(),
            www_authenticate: None,
        }
    }

    pub fn bad_request(code: &'static str, description: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, description)
    }

    pub fn unauthorized(code: &'static str, description: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, description)
    }

    pub fn forbidden(code: &'static str, description: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, description)
    }

    pub fn not_found(code: &'static str, description: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, description)
    }

    pub fn conflict(code: &'static str, description: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, description)
    }

    pub fn too_many_requests(description: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", description)
    }

    pub fn internal(description: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", description)
    }

    pub fn with_www_authenticate(mut self, header: String) -> Self {
        self.www_authenticate = Some(header);
        self
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.description)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.code,
            "error_description": self.description,
        }));
        let mut resp = (self.status, body).into_response();
        if let Some(header) = self.www_authenticate {
            if let Ok(val) = header.parse() {
                resp.headers_mut().insert(http::header::WWW_AUTHENTICATE, val);
            }
        }
        resp
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(err: rusqlite::Error) -> Self {
        tracing::error!(error = %err, "database error");
        ApiError::internal("database operation failed")
    }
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
pub struct OAuthClient {
    pub id: String,
    pub name: String,
    pub kind: String, // "static" | "dcr" | "cimd"
    pub redirect_uris: Vec<String>,
    pub auth_method: String, // "none" | "client_secret_post" | "client_secret_basic"
    pub secret_hash: Option<String>,
    pub created: f64,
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
pub struct RoomView {
    pub id: String,
    pub name: String,
    pub members: Vec<MemberSummary>,
    pub unread_count: i64,
    pub broadcast_allowed: bool,
    pub paused: bool,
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
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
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
    #[serde(default)]
    pub wake_queued: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_reply_to: Option<bool>,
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
    pub accepted: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_status: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptResult {
    pub message_id: String,
    pub acknowledged_at: Option<f64>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub public_url: String,
    pub db_path: std::path::PathBuf,
    pub bind_addr: String,
    pub development: bool,
    pub admin_hash: Option<String>,
    pub signing_secret: Option<String>,
}
