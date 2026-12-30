use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use reqwest::redirect::Policy;
use serde_json::{json, Value};
use url::{Host, Url};

use crate::crypto;
use crate::relay::Relay;
use crate::types::{ApiError, OAuthClient};

const MAX_URL_LEN: usize = 2048;
const MAX_CIMD_BYTES: usize = 32 * 1024;
const MAX_WEBHOOK_RESP_BYTES: usize = 16 * 1024;
const EGRESS_TIMEOUT_SECS: u64 = 8;
const EGRESS_CONNECT_TIMEOUT_SECS: u64 = 5;
const DISPATCHER_FALLBACK_TICK_SECS: u64 = 2;
const OPERATOR_SYNC_INTERVAL_SECS: u64 = 10;

fn is_global_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Unspecified 0.0.0.0/8
    if o[0] == 0 {
        return false;
    }
    // Private RFC1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() {
        return false;
    }
    // Carrier-grade NAT (RFC6598): 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    // Loopback 127.0.0.0/8
    if ip.is_loopback() {
        return false;
    }
    // Link-local 169.254.0.0/16
    if ip.is_link_local() {
        return false;
    }
    // IETF protocol assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // Documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if ip.is_documentation() {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Multicast 224.0.0.0/4 & reserved 240.0.0.0/4 & broadcast 255.255.255.255
    if ip.is_multicast() || ip.is_broadcast() || o[0] >= 240 {
        return false;
    }
    true
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    // Check IPv4-mapped (::ffff:a.b.c.d)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_ipv4(v4);
    }
    let s = ip.segments();
    // IPv4-compatible deprecated ::a.b.c.d
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> validate embedded IPv4
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return is_global_ipv4(v4);
    }
    // Unique local address (fc00::/7)
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast (fe80::/10)
    if (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated site-local (fec0::/10)
    if (s[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Documentation (2001:db8::/32)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // Benchmarking (2001:2::/48)
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return false;
    }
    // Teredo (2001:0000::/32) and 6to4 (2002::/16) can encapsulate non-global IPv4
    if (s[0] == 0x2001 && s[1] == 0x0000) || s[0] == 0x2002 {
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

/// Validates an outbound URL against SSRF rules and resolves DNS to globally routable addresses.
///
/// In `development` mode, `http://127.0.0.1[:port]/...` is permitted for local testing.
pub async fn validate_egress_url(
    url_str: &str,
    development: bool,
) -> Result<(Url, Vec<SocketAddr>), ApiError> {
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

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ApiError::bad_request("invalid_url", "URL is missing a valid port"))?;

    let host = parsed
        .host()
        .ok_or_else(|| ApiError::bad_request("invalid_url", "URL is missing a host"))?;

    let addrs: Vec<SocketAddr> = match host {
        Host::Ipv4(v4) => {
            if !dev_loopback && !is_global_ipv4(v4) {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    "URL IP address is not globally routable",
                ));
            }
            vec![SocketAddr::new(IpAddr::V4(v4), port)]
        }
        Host::Ipv6(v6) => {
            if !is_global_ipv6(v6) {
                return Err(ApiError::bad_request(
                    "invalid_url",
                    "URL IPv6 address is not globally routable",
                ));
            }
            vec![SocketAddr::new(IpAddr::V6(v6), port)]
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

fn build_pinned_client(url: &Url, addrs: &[SocketAddr]) -> Result<reqwest::Client, ApiError> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(EGRESS_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(EGRESS_CONNECT_TIMEOUT_SECS))
        .user_agent(format!("clankernet/{}", crate::VERSION));

    if let Some(Host::Domain(domain)) = url.host() {
        builder = builder.resolve_to_addrs(domain, addrs);
    }

    builder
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

/// Fetches and validates an OAuth Client ID Metadata Document (CIMD).
pub async fn verify_cimd(
    client_url: &str,
    redirect_uri: &str,
    development: bool,
) -> Result<OAuthClient, ApiError> {
    let (parsed, addrs) = validate_egress_url(client_url, development).await?;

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

    let client = build_pinned_client(&parsed, &addrs)?;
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

/// Sends a signed webhook POST using an SSRF-safe DNS-pinned HTTP client.
#[allow(clippy::too_many_arguments)]
pub async fn send_webhook(
    url: &str,
    secret: &str,
    previous_secret: Option<&str>,
    subscription_id: &str,
    event_id: &str,
    payload: &Value,
    format: &str,
    development: bool,
) -> Result<(u16, Bytes), ApiError> {
    let (parsed, addrs) = validate_egress_url(url, development).await?;
    let client = build_pinned_client(&parsed, &addrs)?;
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
                format!("unsupported webhook format '{other}'; expected 'standard', 'hmac-sha256', or 'bearer'"),
            ));
        }
    }

    let resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| ApiError::bad_request("webhook_failed", format!("webhook request failed: {e}")))?;

    let status = resp.status().as_u16();
    let resp_bytes = read_body_limited(resp, MAX_WEBHOOK_RESP_BYTES)
        .await
        .unwrap_or_default();

    Ok((status, resp_bytes))
}

/// Performs the standard webhook ownership challenge handshake.
pub async fn verify_challenge(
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

/// Spawns the event-driven background webhook dispatcher task.
pub fn spawn_dispatcher(relay: Relay) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let notify = relay.wake_notify();
        let development = relay.development();
        let mut last_sync: Option<Instant> = None;

        loop {
            let should_sync = last_sync
                .map(|t| t.elapsed() >= Duration::from_secs(OPERATOR_SYNC_INTERVAL_SECS))
                .unwrap_or(true);
            if should_sync {
                if let Err(err) = relay.sync_operator_webhooks() {
                    tracing::warn!(error = %err, "failed to sync operator webhooks");
                }
                last_sync = Some(Instant::now());
            }

            loop {
                let delivery = match relay.claim_next_delivery() {
                    Ok(Some(d)) => d,
                    Ok(None) => break,
                    Err(err) => {
                        tracing::error!(error = %err, "failed to claim next webhook delivery");
                        break;
                    }
                };

                let now = crypto::now_secs();
                if !delivery.allowed || delivery.sub_expires <= now {
                    if let Err(err) = relay.finish_delivery(&delivery, 0) {
                        tracing::warn!(delivery_id = %delivery.id, error = %err, "failed to finalize skipped delivery");
                    }
                    continue;
                }

                let payload = json!({
                    "eventId": delivery.id,
                    "timestamp": crypto::format_rfc3339_utc(delivery.created),
                    "cursor": Value::Null,
                    "name": "message.created",
                    "data": {
                        "message_id": delivery.message_id,
                        "room": delivery.room,
                        "sender": delivery.sender,
                        "seq": delivery.seq,
                    }
                });

                let status = match send_webhook(
                    &delivery.url,
                    &delivery.secret,
                    delivery.previous_secret.as_deref(),
                    &delivery.subscription_id,
                    &delivery.id,
                    &payload,
                    &delivery.format,
                    development,
                )
                .await
                {
                    Ok((code, _)) => code,
                    Err(err) => {
                        tracing::warn!(
                            delivery_id = %delivery.id,
                            subscription_id = %delivery.subscription_id,
                            error = %err,
                            "webhook delivery failed"
                        );
                        0
                    }
                };

                if let Err(err) = relay.finish_delivery(&delivery, status) {
                    tracing::error!(
                        delivery_id = %delivery.id,
                        status,
                        error = %err,
                        "failed to record webhook delivery outcome"
                    );
                }
            }

            tokio::select! {
                _ = notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(DISPATCHER_FALLBACK_TICK_SECS)) => {}
            }
        }
    })
}
