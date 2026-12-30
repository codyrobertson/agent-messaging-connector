use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::crypto;
use crate::relay::Relay;
use crate::types::{ApiError, AuthGrant, DEFAULT_MCP_VERSION, SUPPORTED_MCP_VERSIONS};
use crate::webhooks;
use crate::VERSION;

const DEFAULT_SUB_TTL: i64 = 86_400;

/// Returns 405 Method Not Allowed for `GET /mcp` on this stateless relay.
pub async fn handle_get() -> Response {
    let body = Json(json!({
        "error": "method_not_allowed",
        "error_description": "Stateless MCP endpoint; use POST /mcp with JSON-RPC 2.0."
    }));
    let mut resp = (StatusCode::METHOD_NOT_ALLOWED, body).into_response();
    if let Ok(val) = "POST".parse() {
        resp.headers_mut().insert(header::ALLOW, val);
    }
    resp
}

fn bearer_challenge(relay: &Relay) -> String {
    format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/mcp\"",
        relay.public_url().trim_end_matches('/')
    )
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = value.splitn(2, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn rpc_ok(id: Value, result: Value) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response()
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    }))
    .into_response()
}

fn require_scope(grant: &AuthGrant, scope: &str) -> Result<(), ApiError> {
    if grant.scopes.iter().any(|s| s == scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "insufficient_scope",
            format!("token is missing required scope '{scope}'"),
        ))
    }
}

fn require_any_scope(grant: &AuthGrant, scopes: &[&str]) -> Result<(), ApiError> {
    if scopes
        .iter()
        .any(|needed| grant.scopes.iter().any(|s| s == needed))
    {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "insufficient_scope",
            format!(
                "token requires one of the following scopes: {}",
                scopes.join(", ")
            ),
        ))
    }
}

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, ApiError> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(
                "invalid_params",
                format!("missing required string argument '{field}'"),
            )
        })
}

fn opt_str<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn tools_schema() -> Value {
    json!([
        {
            "name": "rooms",
            "description": "List your rooms, members, and unread message counts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["messages:read"] }]
        },
        {
            "name": "send",
            "description": "Send a message to a room. Auto-selects the room (when in 1 room) and peer (in 2-agent rooms). Passing reply_to also acknowledges that inbound message automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string", "description": "Target room ID (optional if you belong to only one room)." },
                    "body": { "type": "string", "description": "Message text (max 64 KiB)." },
                    "recipient": { "type": "string", "description": "Optional recipient agent ID (auto-selected in 2-agent rooms)." },
                    "broadcast": { "type": "boolean", "description": "If true, deliver to all other room members (requires broadcast permission)." },
                    "idempotency_key": { "type": "string", "description": "Optional idempotency key to deduplicate retries." },
                    "reply_to": { "type": "string", "description": "Optional inbound message_id being replied to (automatically acknowledged on send)." },
                    "metadata": { "type": "object", "description": "Optional structured JSON metadata attached to the message." }
                },
                "required": ["body"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": true },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["messages:send"] }]
        },
        {
            "name": "inbox",
            "description": "Read messages from a room. Pass mark_read=true to read and acknowledge in one call. Room is optional if you belong to only one room.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string", "description": "Room ID to read (optional if you belong to only one room)." },
                    "unread_only": { "type": "boolean", "default": true, "description": "Return only unacknowledged messages (default true)." },
                    "after": { "type": "integer", "default": 0, "description": "Return messages with seq greater than this cursor." },
                    "limit": { "type": "integer", "default": 50, "description": "Maximum number of messages to return (1-200)." },
                    "mark_read": { "type": "boolean", "default": false, "description": "Acknowledge returned inbound messages in the same call." },
                    "include_sent": { "type": "boolean", "default": false, "description": "Include messages sent by this agent." }
                },
                "required": [],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["messages:read"] }]
        },
        {
            "name": "ack",
            "description": "Acknowledge one message, multiple messages, or all messages up to a sequence number.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Single message ID to acknowledge." },
                    "message_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "List of message IDs to acknowledge."
                    },
                    "room": { "type": "string", "description": "Room ID (used with through_seq)." },
                    "through_seq": { "type": "integer", "description": "Acknowledge all unread inbound messages in room up to and including this seq." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["messages:read"] }]
        },
        {
            "name": "receipt",
            "description": "Check acknowledgement and webhook delivery status for a message.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string", "description": "Message ID to inspect." }
                },
                "required": ["message_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false },
            "securitySchemes": [{ "type": "oauth2", "scopes": [] }]
        },
        {
            "name": "subscribe",
            "description": "Register or refresh a webhook subscription for room message notifications.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string", "description": "Room ID to watch (optional if you belong to only one room)." },
                    "url": { "type": "string", "description": "HTTPS webhook endpoint URL." },
                    "secret": { "type": "string", "description": "Signing secret (whsec_... for 'standard', shared secret for 'hmac-sha256', or bearer token for 'bearer')." },
                    "ttl": { "type": "integer", "default": 86400, "description": "Subscription lifetime in seconds." },
                    "format": {
                        "type": "string",
                        "enum": ["auto", "standard", "hmac-sha256", "bearer"],
                        "default": "auto",
                        "description": "Webhook auth format (defaults to auto-detection from URL/secret)."
                    }
                },
                "required": ["url", "secret"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": true },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["events:subscribe"] }]
        },
        {
            "name": "unsubscribe",
            "description": "Remove a webhook subscription by subscription_id or by room and url.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subscription_id": { "type": "string", "description": "Subscription ID returned by subscribe." },
                    "room": { "type": "string", "description": "Room ID of the subscription." },
                    "url": { "type": "string", "description": "Webhook URL of the subscription." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false },
            "securitySchemes": [{ "type": "oauth2", "scopes": ["events:subscribe"] }]
        }
    ])
}

async fn perform_subscribe(
    relay: &Relay,
    grant: &AuthGrant,
    args: &Value,
) -> Result<Value, ApiError> {
    require_scope(grant, "events:subscribe")?;
    let room = relay.resolve_room(grant, opt_str(args, "room"))?;
    let url = req_str(args, "url")?;
    let secret = req_str(args, "secret")?;
    let ttl = args
        .get("ttl")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_SUB_TTL);
    if ttl <= 0 {
        return Err(ApiError::bad_request(
            "invalid_params",
            "ttl must be a positive integer number of seconds",
        ));
    }
    let raw_format = opt_str(args, "format").unwrap_or("auto");
    let format = if raw_format.eq_ignore_ascii_case("auto") {
        webhooks::infer_webhook_format(url, secret)
    } else if matches!(raw_format, "standard" | "hmac-sha256" | "bearer") {
        raw_format
    } else {
        return Err(ApiError::bad_request(
            "invalid_params",
            format!("unsupported webhook format '{raw_format}'; expected 'auto', 'standard', 'hmac-sha256', or 'bearer'"),
        ));
    };

    // Validate egress URL upfront before storing or sending verification probes.
    webhooks::validate_egress_url(url, relay.development()).await?;

    if format == "standard" {
        crypto::validate_standard_webhook_secret(secret)?;
    }

    let (sub_id, needs_check) =
        relay.subscription_needs_check(&grant.grant_id, &room, url, secret)?;
    if needs_check && format == "standard" {
        webhooks::verify_challenge(
            relay.egress_client(),
            url,
            secret,
            &sub_id,
            relay.development(),
        )
        .await?;
    }

    let result = relay.upsert_subscription(grant, &room, url, secret, ttl, format, true)?;
    serde_json::to_value(result)
        .map_err(|_| ApiError::internal("failed to serialize subscription result"))
}

async fn perform_unsubscribe(
    relay: &Relay,
    grant: &AuthGrant,
    args: &Value,
) -> Result<Value, ApiError> {
    require_scope(grant, "events:subscribe")?;
    let subscription_id = opt_str(args, "subscription_id");
    let room = opt_str(args, "room");
    let url = opt_str(args, "url");
    if subscription_id.is_none() && (room.is_none() || url.is_none()) {
        return Err(ApiError::bad_request(
            "invalid_params",
            "provide either 'subscription_id' or both 'room' and 'url'",
        ));
    }
    relay.unsubscribe(grant, subscription_id, room, url)?;
    Ok(json!({ "unsubscribed": true }))
}

async fn dispatch_tool(
    relay: &Relay,
    grant: &AuthGrant,
    name: &str,
    args: &Value,
) -> Result<Value, ApiError> {
    let legacy_inbox = name == "agent_inbox";
    let canonical = match name {
        "agent_rooms" => "rooms",
        "agent_send" => "send",
        "agent_inbox" => "inbox",
        "agent_acknowledge" => "ack",
        "agent_receipt" => "receipt",
        "agent_subscribe" => "subscribe",
        "agent_unsubscribe" => "unsubscribe",
        other => other,
    };
    match canonical {
        "rooms" => {
            require_scope(grant, "messages:read")?;
            relay.rooms(grant)
        }
        "send" => {
            require_scope(grant, "messages:send")?;
            let room = relay.resolve_room(grant, opt_str(args, "room"))?;
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "invalid_params",
                        "missing required string argument 'body'",
                    )
                })?;
            let recipient = opt_str(args, "recipient");
            let broadcast = args
                .get("broadcast")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let idempotency_key = opt_str(args, "idempotency_key");
            let reply_to = opt_str(args, "reply_to");
            let metadata = args.get("metadata").cloned().filter(|v| !v.is_null());

            let res = relay.send(
                grant,
                &room,
                body,
                recipient,
                broadcast,
                idempotency_key,
                reply_to,
                metadata,
            )?;
            serde_json::to_value(res)
                .map_err(|_| ApiError::internal("failed to serialize send result"))
        }
        "inbox" => {
            require_scope(grant, "messages:read")?;
            let room = relay.resolve_room(grant, opt_str(args, "room"))?;
            let unread_only = args
                .get("unread_only")
                .and_then(Value::as_bool)
                .unwrap_or(!legacy_inbox);
            let after = args.get("after").and_then(Value::as_i64).unwrap_or(0);
            let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(50);
            let mark_read = args
                .get("mark_read")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_sent = args
                .get("include_sent")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let res = relay.inbox(grant, &room, unread_only, after, limit, mark_read, include_sent)?;
            serde_json::to_value(res)
                .map_err(|_| ApiError::internal("failed to serialize inbox result"))
        }
        "ack" => {
            require_scope(grant, "messages:read")?;
            let message_id = opt_str(args, "message_id");
            let message_ids: Option<Vec<String>> = match args.get("message_ids") {
                Some(v) => {
                    let arr = v.as_array().ok_or_else(|| {
                        ApiError::bad_request(
                            "invalid_params",
                            "'message_ids' must be an array of strings",
                        )
                    })?;
                    let mut ids = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            ApiError::bad_request(
                                "invalid_params",
                                "every item in 'message_ids' must be a string",
                            )
                        })?;
                        ids.push(s.to_string());
                    }
                    Some(ids)
                }
                None => None,
            };
            let through_seq = args.get("through_seq").and_then(Value::as_i64);
            let resolved_room = if through_seq.is_some() {
                Some(relay.resolve_room(grant, opt_str(args, "room"))?)
            } else {
                opt_str(args, "room").map(ToOwned::to_owned)
            };

            if message_id.is_none()
                && message_ids.is_none()
                && (resolved_room.is_none() || through_seq.is_none())
            {
                return Err(ApiError::bad_request(
                    "invalid_params",
                    "provide 'message_id', 'message_ids', or 'through_seq' (with optional 'room')",
                ));
            }

            let res = relay.ack(
                grant,
                message_id,
                message_ids.as_deref(),
                resolved_room.as_deref(),
                through_seq,
            )?;
            serde_json::to_value(res)
                .map_err(|_| ApiError::internal("failed to serialize ack result"))
        }
        "receipt" => {
            require_any_scope(grant, &["messages:read", "messages:send"])?;
            let message_id = req_str(args, "message_id")?;
            let res = relay.receipt(grant, message_id)?;
            serde_json::to_value(res)
                .map_err(|_| ApiError::internal("failed to serialize receipt result"))
        }
        "subscribe" => perform_subscribe(relay, grant, args).await,
        "unsubscribe" => perform_unsubscribe(relay, grant, args).await,
        other => Err(ApiError::bad_request(
            "unknown_tool",
            format!("unknown tool '{other}'"),
        )),
    }
}

/// Stateless Streamable HTTP MCP handler (`POST /mcp`).
pub async fn handle_post(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Result<Response, ApiError> {
    if let Some(ver_header) = headers.get("mcp-protocol-version") {
        let ver = ver_header.to_str().map_err(|_| {
            ApiError::bad_request("invalid_request", "invalid MCP-Protocol-Version header")
        })?;
        if !SUPPORTED_MCP_VERSIONS.contains(&ver) {
            return Err(ApiError::bad_request(
                "unsupported_protocol_version",
                format!(
                    "unsupported MCP-Protocol-Version '{ver}'; supported: {}",
                    SUPPORTED_MCP_VERSIONS.join(", ")
                ),
            ));
        }
    }

    let token = match extract_bearer(&headers) {
        Some(t) => t,
        None => {
            return Err(
                ApiError::unauthorized("invalid_token", "missing Authorization: Bearer token")
                    .with_www_authenticate(bearer_challenge(&relay)),
            );
        }
    };

    let grant = relay.authenticate(token, None).map_err(|err| {
        if err.status == StatusCode::UNAUTHORIZED {
            err.with_www_authenticate(bearer_challenge(&relay))
        } else {
            err
        }
    })?;

    let obj = match req.as_object() {
        Some(o) => o,
        None => {
            return Ok(rpc_err(Value::Null, -32600, "Invalid Request: expected JSON object"));
        }
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Ok(rpc_err(
            obj.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be '2.0'",
        ));
    }
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return Ok(rpc_err(
                obj.get("id").cloned().unwrap_or(Value::Null),
                -32600,
                "Invalid Request: missing method",
            ));
        }
    };

    // JSON-RPC 2.0 notifications omit the `id` field.
    let id = match obj.get("id") {
        Some(id_val) => id_val.clone(),
        None => {
            return Ok(StatusCode::ACCEPTED.into_response());
        }
    };

    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_VERSION);
            let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&client_ver) {
                client_ver
            } else {
                DEFAULT_MCP_VERSION
            };
            rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {},
                        "events": {},
                        "experimental": {
                            "agent-messaging/events-v1": {}
                        }
                    },
                    "serverInfo": {
                        "name": "clankernet",
                        "version": VERSION
                    },
                    "instructions": "ClankerNet MCP messaging relay. Fast patterns: `inbox(mark_read=true)` reads & acks in 1 call; `send(body, reply_to=...)` sends & auto-acks the replied message in 1 call (`wake_queued` shows how many peer webhooks fired). `room` is auto-selected in 1-room setups and `recipient` in 2-agent rooms. Use `rooms` for room/unread overview and `receipt` for delivery & HTTP status."
                }),
            )
        }
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tools_schema() })),
        "tools/call" => {
            let tool_name = match params.get("name").and_then(Value::as_str) {
                Some(n) => n,
                None => return Ok(rpc_err(id, -32602, "Invalid params: missing tool name")),
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Ok(rpc_err(
                    id,
                    -32602,
                    "Invalid params: tool arguments must be an object",
                ));
            }
            match dispatch_tool(&relay, &grant, tool_name, &arguments).await {
                Ok(val) => {
                    let text = serde_json::to_string(&val).unwrap_or_else(|_| val.to_string());
                    rpc_ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": val,
                            "isError": false
                        }),
                    )
                }
                Err(err) => rpc_ok(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("{}: {}", err.code, err.description)
                        }],
                        "isError": true
                    }),
                ),
            }
        }
        "events/list" => {
            if let Err(err) = require_scope(&grant, "events:subscribe") {
                return Ok(rpc_err(id, -32602, format!("{}: {}", err.code, err.description)));
            }
            let room_ids: Vec<String> = match relay.rooms(&grant) {
                Ok(v) => v
                    .get("rooms")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|r| r.get("id").and_then(Value::as_str).map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                Err(err) => {
                    return Ok(rpc_err(id, -32602, format!("{}: {}", err.code, err.description)));
                }
            };
            rpc_ok(
                id,
                json!({
                    "events": [
                        {
                            "name": "message.created",
                            "description": "Fired when a new message is posted to a room for this agent.",
                            "delivery": ["webhook"],
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "room": {
                                        "type": "string",
                                        "enum": room_ids
                                    }
                                },
                                "required": ["room"],
                                "additionalProperties": false
                            },
                            "payloadSchema": {
                                "type": "object",
                                "properties": {
                                    "message_id": { "type": "string" },
                                    "room": { "type": "string" },
                                    "sender": { "type": "string" },
                                    "seq": { "type": "integer" }
                                },
                                "required": ["message_id", "room", "sender", "seq"],
                                "additionalProperties": false
                            }
                        }
                    ]
                }),
            )
        }
        "events/subscribe" => {
            // Support both ChatGPT native MCP Events format ({name, arguments:{room}, delivery:{mode,url,secret}, ttlMs})
            // and flat format ({room, url, secret, ttl, format}).
            let normalized = if params.get("delivery").is_some() || params.get("arguments").is_some() {
                let name = params.get("name").and_then(Value::as_str);
                let delivery = params.get("delivery");
                let mode = delivery.and_then(|d| d.get("mode")).and_then(Value::as_str);
                let url = delivery.and_then(|d| d.get("url")).and_then(Value::as_str);
                let secret = delivery.and_then(|d| d.get("secret")).and_then(Value::as_str);
                let room = params
                    .get("arguments")
                    .and_then(|a| a.get("room"))
                    .and_then(Value::as_str);
                let extra_args = params
                    .get("arguments")
                    .and_then(Value::as_object)
                    .map(|m| m.len() != 1 || !m.contains_key("room"))
                    .unwrap_or(true);
                if name != Some("message.created") || mode != Some("webhook") || extra_args {
                    return Ok(rpc_err(id, -32602, "Invalid or unauthorized subscription"));
                }
                let ttl_secs = match params.get("ttlMs") {
                    None | Some(Value::Null) => DEFAULT_SUB_TTL,
                    Some(v) => match v.as_i64() {
                        Some(ms) if ms > 0 => ms.clamp(60_000, 86_400_000) / 1000,
                        _ => return Ok(rpc_err(id, -32602, "Invalid ttlMs")),
                    },
                };
                json!({
                    "room": room.unwrap_or(""),
                    "url": url.unwrap_or(""),
                    "secret": secret.unwrap_or(""),
                    "ttl": ttl_secs,
                    "format": "standard"
                })
            } else {
                params.clone()
            };
            match perform_subscribe(&relay, &grant, &normalized).await {
                Ok(val) => {
                    let sub_id = val.get("id").and_then(Value::as_str).unwrap_or("");
                    let expires_at = val.get("expires_at").and_then(Value::as_f64).unwrap_or(0.0);
                    rpc_ok(
                        id,
                        json!({
                            "id": sub_id,
                            "refreshBefore": crypto::format_rfc3339_utc(expires_at),
                            "cursor": Value::Null,
                            "truncated": false
                        }),
                    )
                }
                Err(err) if err.code == "callback_verification_failed" => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32015,
                            "message": "Callback verification failed",
                            "data": { "reason": "challenge_failed" }
                        }
                    })),
                )
                    .into_response(),
                Err(err) => rpc_err(id, -32602, format!("{}: {}", err.code, err.description)),
            }
        }
        "events/unsubscribe" => {
            // Support {id}, {subscription_id}, flat {room, url}, or ChatGPT nested {name, arguments:{room}, delivery:{mode,url}}.
            let normalized = if let Some(sub_id) = params.get("id").and_then(Value::as_str) {
                json!({ "subscription_id": sub_id })
            } else if params.get("delivery").is_some() || params.get("arguments").is_some() {
                let name = params.get("name").and_then(Value::as_str);
                let delivery = params.get("delivery");
                let mode = delivery.and_then(|d| d.get("mode")).and_then(Value::as_str);
                let url = delivery.and_then(|d| d.get("url")).and_then(Value::as_str);
                let room = params
                    .get("arguments")
                    .and_then(|a| a.get("room"))
                    .and_then(Value::as_str);
                if name != Some("message.created") || mode != Some("webhook") {
                    return Ok(rpc_err(id, -32602, "Invalid or unauthorized unsubscribe"));
                }
                json!({
                    "room": room.unwrap_or(""),
                    "url": url.unwrap_or("")
                })
            } else {
                params.clone()
            };
            match perform_unsubscribe(&relay, &grant, &normalized).await {
                Ok(val) => rpc_ok(id, val),
                Err(err) => rpc_err(id, -32602, format!("{}: {}", err.code, err.description)),
            }
        }
        other => rpc_err(id, -32601, format!("method not found: {other}")),
    };

    Ok(resp)
}
