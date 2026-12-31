use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use serde_json::{json, Value};
use sqlx::postgres::PgListener;
use tokio::sync::Semaphore;
use url::{Host, Url};

use crate::crypto;
use crate::relay::Relay;
use crate::types::{ApiError, OAuthClient, PendingDelivery, WakeEvent};

const MAX_URL_LEN: usize = 2048;
const MAX_CIMD_BYTES: usize = 32 * 1024;
const MAX_WEBHOOK_RESP_BYTES: usize = 16 * 1024;
const EGRESS_TIMEOUT_SECS: u64 = 8;
const EGRESS_CONNECT_TIMEOUT_SECS: u64 = 5;
const DNS_CACHE_TTL_SECS: u64 = 60;
const DNS_CACHE_MAX_ENTRIES: usize = 256;
const DISPATCHER_IDLE_FALLBACK_SECS: u64 = 30;
const MAX_CONCURRENT_DELIVERIES: usize = 32;

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 {
        return false;
    }
    if ip.is_private() {
        return false;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    if ip.is_loopback() || ip.is_link_local() {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    if ip.is_documentation() {
        return false;
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if ip.is_multicast() || ip.is_broadcast() || o[0] >= 240 {
        return false;
    }
    true
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_ipv4(v4);
    }
    let s = ip.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false;
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return is_global_ipv4(v4);
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    if (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
        || (s[0] == 0x2001 && s[1] == 0x0000)
        || s[0] == 0x2002
    {
        return false;
    }
    true
}

fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_ipv4(v4),
        IpAddr::V6(v6) => is_global_ipv6(v6),
    }
}

fn is_dev_loopback(url: &Url, development: bool) -> bool {
    development && url.host_str() == Some("127.0.0.1")
}

/// Infers the right webhook auth format when callers pass `"auto"` or omit it for known targets.
pub fn infer_webhook_format(url: &str, secret: &str) -> &'static str {
    let trimmed_secret = secret.trim();
    if trimmed_secret.starts_with("whsec_") {
        return "standard";
    }
    if trimmed_secret.starts_with("crsr_")
        || trimmed_secret.starts_with("Bearer ")
        || trimmed_secret.starts_with("bearer ")
        || url.to_ascii_lowercase().contains("api2.cursor.sh/")
    {
        return "bearer";
    }
    "hmac-sha256"
}

/// Fast syntax + IP-literal SSRF check (zero DNS/network I/O).
pub fn validate_egress_url_syntax(url_str: &str, development: bool) -> Result<Url, ApiError> {
    if url_str.is_empty() || url_str.len() > MAX_URL_LEN {
        return Err(ApiError::bad_request(
            "invalid_url",
            "URL must be between 1 and 2048 characters",
        ));
    }
    if url_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError::bad_request(
            "invalid_url",
            "URL must not contain control characters or whitespace",
        ));
    }

    let parsed = Url::parse(url_str)
        .map_err(|_| ApiError::bad_request("invalid_url", "URL could not be parsed"))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::bad_request(
            "invalid_url",
            "URL must not contain userinfo credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ApiError::bad_request(
            "invalid_url",
            "URL must not contain a fragment",
        ));
    }

    let dev_loopback = is_dev_loopback(&parsed, development);
    match parsed.scheme() {
        "https" => {}
        "http" if dev_loopback => {}
        _ => {
            return Err(ApiError::bad_request(
                "invalid_url",
                "URL must use https://",
            ));
        }
    }

    if parsed.port_or_known_default().is_none() {
        return Err(ApiError::bad_request(
            "invalid_url",
            "URL is missing a valid port",
        ));
    }

    match parsed
        .host()
        .ok_or_else(|| ApiError::bad_request("invalid_url", "URL is missing a host"))?
    {
        Host::Ipv4(v4) => {
            if !dev_loopback && !is_global_ipv4(v4) {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    "URL IP address is not globally routable",
                ));
            }
        }
        Host::Ipv6(v6) => {
            if !is_global_ipv6(v6) {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    "URL IPv6 address is not globally routable",
                ));
            }
        }
        Host::Domain(domain) => {
            if domain.is_empty() {
                return Err(ApiError::bad_request("invalid_url", "URL host is empty"));
            }
            let lower = domain.to_ascii_lowercase();
            if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    "URL host must not target localhost or local domains",
                ));
            }
        }
    }

    Ok(parsed)
}

pub async fn validate_egress_url(
    url_str: &str,
    development: bool,
) -> Result<(Url, Vec<SocketAddr>), ApiError> {
    let parsed = validate_egress_url_syntax(url_str, development)?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ApiError::bad_request("invalid_url", "URL is missing a valid port"))?;

    let addrs: Vec<SocketAddr> = match parsed
        .host()
        .ok_or_else(|| ApiError::bad_request("invalid_url", "URL is missing a host"))?
    {
        Host::Ipv4(v4) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        Host::Ipv6(v6) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        Host::Domain(domain) => {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| {
                    ApiError::bad_request(
                        "invalid_url",
                        format!("failed to resolve URL host '{domain}': {e}"),
                    )
                })?
                .collect();
            if resolved.is_empty() {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    format!("URL host '{domain}' did not resolve to any address"),
                ));
            }
            for addr in &resolved {
                if !is_global_ip(addr.ip()) {
                    return Err(ApiError::bad_request(
                        "invalid_url",
                        format!(
                            "URL host '{domain}' resolved to a non-public IP address ({})",
                            addr.ip()
                        ),
                    ));
                }
            }
            resolved
        }
    };

    Ok((parsed, addrs))
}

type DnsCache = Arc<Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>>;

struct SsrfSafeResolver {
    development: bool,
    cache: DnsCache,
}

impl SsrfSafeResolver {
    fn new(development: bool) -> Self {
        Self {
            development,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let development = self.development;
        let cache = Arc::clone(&self.cache);

        Box::pin(async move {
            if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("blocked non-public host '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            if let Ok(guard) = cache.lock() {
                if let Some((inserted_at, ips)) = guard.get(&host) {
                    if inserted_at.elapsed() < Duration::from_secs(DNS_CACHE_TTL_SECS) {
                        let addrs: Vec<SocketAddr> =
                            ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
                        return Ok(Box::new(addrs.into_iter()) as Addrs);
                    }
                }
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();

            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("host '{host}' did not resolve to any address"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let mut ips = Vec::with_capacity(resolved.len());
            for addr in &resolved {
                let ip = addr.ip();
                let allowed = is_global_ip(ip)
                    || (development && ip == IpAddr::V4(Ipv4Addr::LOCALHOST));
                if !allowed {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("host '{host}' resolved to non-public IP {ip}"),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                ips.push(ip);
            }

            if let Ok(mut guard) = cache.lock() {
                if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                    let ttl = Duration::from_secs(DNS_CACHE_TTL_SECS);
                    guard.retain(|_, (t, _)| t.elapsed() < ttl);
                    if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                        guard.clear();
                    }
                }
                guard.insert(host, (Instant::now(), ips.clone()));
            }

            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

pub fn build_egress_client(development: bool) -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .dns_resolver(Arc::new(SsrfSafeResolver::new(development)))
        .redirect(Policy::none())
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(8)
        .timeout(Duration::from_secs(EGRESS_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(EGRESS_CONNECT_TIMEOUT_SECS))
        .user_agent(format!("clankernet/{}", crate::VERSION))
        .build()
        .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))
}

async fn read_body_limited(mut resp: reqwest::Response, limit: usize) -> Result<Bytes, ApiError> {
    if let Some(len) = resp.content_length() {
        if len as usize > limit {
            return Err(ApiError::bad_request(
                "response_too_large",
                format!("remote response exceeded {limit} byte limit"),
            ));
        }
    }
    let mut buf = BytesMut::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ApiError::bad_request("egress_error", format!("failed reading response: {e}")))?
    {
        if buf.len() + chunk.len() > limit {
            return Err(ApiError::bad_request(
                "response_too_large",
                format!("remote response exceeded {limit} byte limit"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

fn is_json_content_type(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let media = s.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            media == "application/json" || media.ends_with("+json")
        })
        .unwrap_or(false)
}

pub async fn verify_cimd(
    client: &reqwest::Client,
    client_url: &str,
    redirect_uri: &str,
    development: bool,
) -> Result<OAuthClient, ApiError> {
    let parsed = validate_egress_url_syntax(client_url, development)?;

    if parsed.query().is_some() {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client_id URL must not contain a query string",
        ));
    }
    let path = parsed.path();
    if path.is_empty() || path == "/" {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client_id URL must have a non-root path",
        ));
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client_id URL must not contain dot segments",
        ));
    }

    let resp = client
        .get(parsed.clone())
        .header(http::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| {
            ApiError::bad_request(
                "invalid_client",
                format!("failed to fetch CIMD metadata from {client_url}: {e}"),
            )
        })?;

    if !resp.status().is_success() {
        return Err(ApiError::bad_request(
            "invalid_client",
            format!(
                "CIMD metadata endpoint returned HTTP {} for {client_url}",
                resp.status().as_u16()
            ),
        ));
    }
    if !is_json_content_type(resp.headers()) {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD metadata endpoint must respond with application/json",
        ));
    }

    let body = read_body_limited(resp, MAX_CIMD_BYTES).await?;
    let doc: Value = serde_json::from_slice(&body).map_err(|_| {
        ApiError::bad_request("invalid_client", "CIMD metadata document is not valid JSON")
    })?;

    if doc.get("client_id").and_then(Value::as_str) != Some(client_url) {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD document client_id must exactly match the client_id URL",
        ));
    }

    let redirect_uris: Vec<String> = doc
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ApiError::bad_request(
                "invalid_client",
                "CIMD document must include a redirect_uris array",
            )
        })?
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();

    if redirect_uris.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD document redirect_uris must not be empty",
        ));
    }
    if !redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("redirect_uri '{redirect_uri}' is not listed in CIMD redirect_uris"),
        ));
    }

    let supports_none_auth = doc
        .get("token_endpoint_auth_methods_supported")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("none")))
        .unwrap_or(false)
        || doc.get("token_endpoint_auth_method").and_then(Value::as_str) == Some("none");

    if !supports_none_auth {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client must support token_endpoint_auth_method 'none'",
        ));
    }

    let has_auth_code = doc
        .get("grant_types")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("authorization_code")))
        .unwrap_or(false);
    if !has_auth_code {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client grant_types must include 'authorization_code'",
        ));
    }

    let has_code_resp = doc
        .get("response_types")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("code")))
        .unwrap_or(false);
    if !has_code_resp {
        return Err(ApiError::bad_request(
            "invalid_client",
            "CIMD client response_types must include 'code'",
        ));
    }

    let name = doc
        .get("client_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| parsed.host_str().unwrap_or(client_url).to_string());

    Ok(OAuthClient {
        id: client_url.to_string(),
        name,
        kind: "cimd".to_string(),
        redirect_uris,
        auth_method: "none".to_string(),
        secret_hash: None,
        created: crypto::now_secs(),
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn send_webhook(
    client: &reqwest::Client,
    url: &str,
    secret: &str,
    previous_secret: Option<&str>,
    subscription_id: &str,
    event_id: &str,
    payload: &Value,
    format: &str,
    development: bool,
) -> Result<(u16, Bytes), ApiError> {
    let parsed = validate_egress_url_syntax(url, development)?;
    let body = serde_json::to_vec(payload)
        .map_err(|_| ApiError::internal("failed to serialize webhook payload"))?;

    let mut req = client
        .post(parsed)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("webhook-id", event_id);

    match format {
        "standard" => {
            let timestamp = crypto::now_secs() as i64;
            let mut sig = crypto::standard_webhook_signature(secret, event_id, timestamp, &body)?;
            if let Some(prev) = previous_secret {
                if !prev.is_empty() {
                    if let Ok(prev_sig) =
                        crypto::standard_webhook_signature(prev, event_id, timestamp, &body)
                    {
                        sig.push(' ');
                        sig.push_str(&prev_sig);
                    }
                }
            }
            req = req
                .header("webhook-timestamp", timestamp.to_string())
                .header("webhook-signature", sig)
                .header("X-MCP-Subscription-Id", subscription_id);
        }
        "hmac-sha256" => {
            let sig = crypto::hmac_sha256_signature(secret, &body)?;
            req = req.header("X-Hub-Signature-256", sig);
        }
        "bearer" => {
            let raw_token = secret
                .strip_prefix("Bearer ")
                .or_else(|| secret.strip_prefix("bearer "))
                .unwrap_or(secret);
            let sig = crypto::hmac_sha256_signature(raw_token, &body)?;
            req = req
                .header(http::header::AUTHORIZATION, format!("Bearer {raw_token}"))
                .header("X-Hub-Signature-256", sig);
        }
        other => {
            return Err(ApiError::bad_request(
                "invalid_format",
                format!(
                    "unsupported webhook format '{other}'; expected 'standard', 'hmac-sha256', or 'bearer'"
                ),
            ));
        }
    }

    let resp = req.body(body).send().await.map_err(|e| {
        ApiError::bad_request("webhook_failed", format!("webhook request failed: {e}"))
    })?;

    let status = resp.status().as_u16();
    let resp_bytes = read_body_limited(resp, MAX_WEBHOOK_RESP_BYTES)
        .await
        .unwrap_or_default();

    Ok((status, resp_bytes))
}

pub async fn verify_challenge(
    client: &reqwest::Client,
    url: &str,
    secret: &str,
    subscription_id: &str,
    development: bool,
) -> Result<(), ApiError> {
    let nonce = crypto::fresh_token();
    let event_id = format!("verify_{}", crypto::fresh_token());
    let payload = json!({
        "type": "verification",
        "challenge": nonce,
    });

    let (status, resp_bytes) = send_webhook(
        client,
        url,
        secret,
        None,
        subscription_id,
        &event_id,
        &payload,
        "standard",
        development,
    )
    .await?;

    if !(200..=299).contains(&status) {
        return Err(ApiError::bad_request(
            "callback_verification_failed",
            format!("webhook verification endpoint returned HTTP {status}"),
        ));
    }

    let doc: Value = serde_json::from_slice(&resp_bytes).map_err(|_| {
        ApiError::bad_request(
            "callback_verification_failed",
            "webhook verification response must be valid JSON containing matching 'challenge'",
        )
    })?;

    let returned = doc.get("challenge").and_then(Value::as_str).unwrap_or("");
    if !crypto::constant_time_eq(returned.as_bytes(), nonce.as_bytes()) {
        return Err(ApiError::bad_request(
            "callback_verification_failed",
            "webhook verification response challenge did not match",
        ));
    }

    Ok(())
}

/// Builds the outbound webhook JSON envelope for a claimed delivery.
///
/// - `standard` (ChatGPT native MCP Events) matches strict `payloadSchema`:
///   `{message_id, room, sender, seq}`.
/// - `bearer` & `hmac-sha256` (Grok Bot / Cursor Automations / custom agents) include `sender_name`,
///   `body`, optional `reply_to`, and `recent_context` (last 3 messages) for zero-extra-RTT wakes.
pub fn build_delivery_payload(delivery: &PendingDelivery) -> Value {
    let mut data = json!({
        "message_id": delivery.message_id,
        "room": delivery.room,
        "sender": delivery.sender,
        "seq": delivery.seq,
    });
    if delivery.format != "standard" {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("sender_name".to_string(), json!(delivery.sender_name));
            obj.insert("body".to_string(), json!(delivery.body));
            if let Some(ref rt) = delivery.reply_to {
                obj.insert("reply_to".to_string(), json!(rt));
            }
            if !delivery.recent_context.is_empty() {
                obj.insert("recent_context".to_string(), json!(delivery.recent_context));
            }
        }
    }
    json!({
        "eventId": delivery.id,
        "timestamp": crypto::format_rfc3339_utc(delivery.created),
        "cursor": Value::Null,
        "name": "message.created",
        "data": data,
    })
}

/// Spawns a Postgres `LISTEN` background task for cross-replica instant wake & revocation sync.
pub fn spawn_pg_listener(relay: Relay) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match PgListener::connect_with(relay.pool()).await {
                Ok(mut listener) => {
                    if let Err(err) = listener
                        .listen_all(["clankernet_wake", "clankernet_revoke"])
                        .await
                    {
                        tracing::warn!(error = %err, "failed to subscribe to Postgres LISTEN channels");
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                    tracing::info!("connected Postgres LISTEN (clankernet_wake, clankernet_revoke)");
                    loop {
                        match listener.recv().await {
                            Ok(notif) => match notif.channel() {
                                "clankernet_wake" => {
                                    relay.wake_notify().notify_one();
                                    if let Ok(evt) =
                                        serde_json::from_str::<WakeEvent>(notif.payload())
                                    {
                                        if evt.kind == "board.presence" {
                                            relay.apply_presence_from_event(&evt);
                                        } else if evt.kind == "board.sessions" {
                                            relay.apply_sessions_from_event(&evt);
                                        }
                                        relay.publish_sse(evt);
                                    }
                                }
                                "clankernet_revoke" => {
                                    relay.apply_revocation_notification(notif.payload());
                                }
                                _ => {}
                            },
                            Err(err) => {
                                tracing::warn!(error = %err, "Postgres LISTEN connection dropped; reconnecting");
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to open Postgres LISTEN connection; retrying");
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let _ = relay.refresh_revocation_cache().await;
        }
    })
}

/// Spawns the stateless, multi-replica-safe (`FOR UPDATE SKIP LOCKED`) concurrent webhook dispatcher.
pub fn spawn_dispatcher(relay: Relay) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let notify = relay.wake_notify();
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DELIVERIES));

        if let Err(err) = relay.sync_operator_webhooks().await {
            tracing::warn!(error = %err, "failed to sync operator webhooks on startup");
        }

        loop {
            let mut dispatched_any = false;

            loop {
                let permit = match semaphore.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => return,
                };

                let delivery = match relay.claim_next_delivery().await {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        drop(permit);
                        break;
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::error!(error = %err, "failed to claim next webhook delivery");
                        break;
                    }
                };

                dispatched_any = true;
                let relay_task = relay.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let now = crypto::now_secs();
                    if !delivery.allowed || delivery.sub_expires <= now {
                        let _ = relay_task
                            .finish_delivery(&delivery, 0, 0, Some("subscription_inactive"))
                            .await;
                        return;
                    }

                    let payload = build_delivery_payload(&delivery);
                    let started = Instant::now();
                    let (status, err_msg) = match send_webhook(
                        relay_task.egress_client(),
                        &delivery.url,
                        &delivery.secret,
                        delivery.previous_secret.as_deref(),
                        &delivery.subscription_id,
                        &delivery.id,
                        &payload,
                        &delivery.format,
                        relay_task.development(),
                    )
                    .await
                    {
                        Ok((code, _)) => (code, None),
                        Err(err) => {
                            tracing::warn!(
                                delivery_id = %delivery.id,
                                subscription_id = %delivery.subscription_id,
                                error = %err,
                                "webhook delivery failed"
                            );
                            (0, Some(err.description))
                        }
                    };
                    let latency_ms = started.elapsed().as_millis() as i64;

                    match relay_task
                        .finish_delivery(&delivery, status, latency_ms, err_msg.as_deref())
                        .await
                    {
                        Ok(true) => {
                            // Delivery entered dead_letter — fire optional operator alert webhook.
                            if let Some(alert_url) = relay_task.alert_webhook_url() {
                                let alert_payload = json!({
                                    "event": "clankernet.delivery.dead_letter",
                                    "delivery_id": delivery.id,
                                    "agent": delivery.recipient,
                                    "room": delivery.room,
                                    "message_id": delivery.message_id,
                                    "attempts": delivery.attempts,
                                    "http_status": status,
                                    "error": err_msg,
                                });
                                let _ = relay_task
                                    .egress_client()
                                    .post(alert_url)
                                    .json(&alert_payload)
                                    .send()
                                    .await;
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            tracing::error!(
                                delivery_id = %delivery.id,
                                status,
                                error = %err,
                                "failed to record webhook delivery outcome"
                            );
                        }
                    }
                });
            }

            if dispatched_any {
                tokio::task::yield_now().await;
            }

            let sleep_duration = match relay.next_delivery_delay().await {
                Ok(Some(d)) => d.min(Duration::from_secs(DISPATCHER_IDLE_FALLBACK_SECS)),
                Ok(None) => Duration::from_secs(DISPATCHER_IDLE_FALLBACK_SECS),
                Err(_) => Duration::from_secs(2),
            };

            tokio::select! {
                _ = notify.notified() => {}
                _ = tokio::time::sleep(sleep_duration) => {}
            }
        }
    })
}
