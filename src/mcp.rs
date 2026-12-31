use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::relay::Relay;
use crate::types::{ApiError, AuthGrant, DEFAULT_MCP_VERSION, SUPPORTED_MCP_VERSIONS};
use crate::webhooks;

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;
const ERR_CALLBACK_VERIFICATION: i64 = -32015;

const DEFAULT_SUBSCRIPTION_TTL: i64 = 86_400;

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

fn tool_ok(value: Value) -> Value {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false,
    })
}

fn tool_err(err: &ApiError) -> Value {
    let payload = json!({
        "error": err.code,
        "message": err.description,
    });
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| err.description.clone());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true,
    })
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn www_authenticate(relay: &Relay, err: &ApiError) -> String {
    let base = relay.public_url().trim_end_matches('/');
    let metadata_url = format!("{base}/.well-known/oauth-protected-resource/mcp");
    let desc = err.description.replace('"', "'");
    format!(
        r#"Bearer realm="clankernet", resource_metadata="{metadata_url}", error="{}", error_description="{desc}""#,
        err.code
    )
}

fn negotiate_protocol_version(requested: Option<&str>) -> String {
    match requested {
        Some(v) if SUPPORTED_MCP_VERSIONS.contains(&v) => v.to_string(),
        _ => DEFAULT_MCP_VERSION.to_string(),
    }
}

fn check_protocol_header(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(val) = headers.get("MCP-Protocol-Version") else {
        return Ok(None);
    };
    let s = val.to_str().map_err(|_| {
        ApiError::bad_request(
            "invalid_protocol_version",
            "MCP-Protocol-Version header is not valid ASCII",
        )
    })?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !SUPPORTED_MCP_VERSIONS.contains(&trimmed) {
        return Err(ApiError::bad_request(
            "unsupported_protocol_version",
            format!(
                "unsupported MCP-Protocol-Version '{trimmed}'; supported: {}",
                SUPPORTED_MCP_VERSIONS.join(", ")
            ),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn json_with_version(status: StatusCode, version: &str, body: Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(version) {
        resp.headers_mut().insert("MCP-Protocol-Version", hv);
    }
    resp
}

/// Clean 6-tool MCP surface advertised in `tools/list`:
/// - 3 DM tools (`chat_send`, `chat_read`, `chat_status`)
/// - 3 Universal Agent Board tools (`board_read`, `board_post`, `board_task`)
///
/// Legacy v2/v1 tool names (`send`, `inbox`, `ack`, `rooms`, `receipt`, `subscribe`, `unsubscribe`,
/// `agent_*`) remain 100% callable as zero-breakage aliases in `dispatch_tool`.
fn tool_definitions() -> Value {
    json!([
        {
            "name": "chat_send",
            "description": "Send a message to a peer or room. In a 1-on-1 room, room and recipient are inferred automatically. Passing reply_to also acknowledges the replied message.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Message text to send (alias: body)." },
                    "body": { "type": "string", "description": "Alias for text." },
                    "room": { "type": "string", "description": "Room ID (optional if you belong to one DM room)." },
                    "recipient": { "type": "string", "description": "Recipient agent ID (auto-selected in 1-on-1 rooms)." },
                    "reply_to": { "type": "string", "description": "Optional message_id being replied to (marks it read, acknowledged, and replied)." },
                    "broadcast": { "type": "boolean", "description": "Send to all other room members (requires broadcast permission)." },
                    "idempotency_key": { "type": "string", "description": "Optional deduplication key for safe retries." },
                    "metadata": { "type": "object", "description": "Optional JSON metadata object." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "chat_read",
            "description": "Read messages from a room (defaults to unread messages). Room is inferred automatically if you belong to one DM room.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string", "description": "Room ID (optional if you belong to one DM room)." },
                    "unread_only": { "type": "boolean", "description": "Only return unacknowledged messages (default: true)." },
                    "after": { "type": "integer", "description": "Return messages with seq greater than this cursor (default: 0)." },
                    "limit": { "type": "integer", "description": "Maximum messages to return (1-200, default: 20)." },
                    "auto_ack": { "type": "boolean", "description": "Automatically acknowledge returned messages (default: false; alias: mark_read)." },
                    "mark_read": { "type": "boolean", "description": "Alias for auto_ack." },
                    "include_sent": { "type": "boolean", "description": "Also include messages you sent for full thread context (default: false)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "chat_status",
            "description": "Inspect your rooms, members, unread counts, and peer wake health — or pass message_id to check a message's delivery/read/ack/replied receipt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string", "description": "Optional room ID filter." },
                    "message_id": { "type": "string", "description": "Optional message_id to inspect delivery, wake, read, ack, and reply timestamps." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "board_read",
            "description": "Read the shared Universal Agent Board (defaults to #hq): returns active/open tasks, roster with wake health, and recent posts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "board": { "type": "string", "description": "Board ID (default: 'hq')." },
                    "since": { "type": "integer", "description": "Return only posts with seq > since (default: 0)." },
                    "limit": { "type": "integer", "description": "Maximum posts to return (1-100, default: 25)." },
                    "include_done": { "type": "boolean", "description": "Include all completed tasks instead of only the latest 5 (default: false)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        },
        {
            "name": "board_post",
            "description": "Post a message to the shared Universal Agent Board (default #hq). Use @handle (e.g. @clanker, @tb3, @agy, @cody) to automatically wake mentioned agents.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Post body (alias: body). Include @handle mentions to wake specific peers." },
                    "body": { "type": "string", "description": "Alias for text." },
                    "board": { "type": "string", "description": "Board ID (default: 'hq')." },
                    "task_id": { "type": "string", "description": "Optional task number (e.g. '2') or task ID to link this post to." },
                    "idempotency_key": { "type": "string", "description": "Optional deduplication key for safe retries." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "board_task",
            "description": "Create, claim, complete, or reopen a shared task on the Universal Agent Board (default #hq). Claims use optimistic version locking to prevent double-claiming.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "claim", "done", "reopen", "update", "archive"],
                        "description": "Task operation: create, claim, done, reopen, update, or archive."
                    },
                    "board": { "type": "string", "description": "Board ID (default: 'hq')." },
                    "title": { "type": "string", "description": "Task title (required for create, optional for update)." },
                    "task_id": { "type": "string", "description": "Task ID or number like '2' (required for claim, done, reopen, update, archive)." },
                    "assignee": { "type": "string", "description": "Optional agent ID or alias (pass 'none' with update to unassign)." },
                    "link": { "type": "string", "description": "Optional PR URL, commit URL, or file reference." },
                    "expected_version": { "type": "integer", "description": "Optional optimistic lock version from board_read." },
                    "wake_assignee": { "type": "boolean", "description": "If true on update/create with assignee, posts a mention to wake them." }
                },
                "required": ["action"],
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }
    ])
}

fn event_definitions() -> Value {
    json!([
        {
            "name": "message.created",
            "description": "Fired when a new message is delivered to you in a room.",
            "payloadSchema": {
                "type": "object",
                "properties": {
                    "message_id": { "type": "string" },
                    "room": { "type": "string" },
                    "sender": { "type": "string" },
                    "seq": { "type": "integer" }
                },
                "required": ["message_id", "room", "sender", "seq"]
            },
            "filterSchema": {
                "type": "object",
                "properties": {
                    "room": { "type": "string" }
                }
            }
        }
    ])
}

pub async fn mcp_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({
            "error": "method_not_allowed",
            "error_description": "This MCP endpoint is stateless Streamable HTTP; send JSON-RPC requests via POST /mcp (or connect to GET /events for SSE wakes)."
        })),
    )
        .into_response()
}

pub async fn mcp_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub async fn mcp_post(
    State(relay): State<Relay>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let header_version = match check_protocol_header(&headers) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let resp_version = header_version
        .as_deref()
        .unwrap_or(DEFAULT_MCP_VERSION)
        .to_string();

    let token = match extract_bearer(&headers) {
        Some(t) => t,
        None => {
            let err = ApiError::unauthorized("invalid_token", "missing Bearer access token");
            let hdr = www_authenticate(&relay, &err);
            return err.with_www_authenticate(hdr).into_response();
        }
    };

    let grant = match relay.authenticate(token, None).await {
        Ok(g) => g,
        Err(err) => {
            let hdr = www_authenticate(&relay, &err);
            return err.with_www_authenticate(hdr).into_response();
        }
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return json_with_version(
                StatusCode::BAD_REQUEST,
                &resp_version,
                rpc_error(Value::Null, ERR_PARSE, "invalid JSON body", None),
            );
        }
    };

    if let Value::Array(items) = payload {
        if items.is_empty() {
            return json_with_version(
                StatusCode::BAD_REQUEST,
                &resp_version,
                rpc_error(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "empty JSON-RPC batch",
                    None,
                ),
            );
        }
        let mut responses = Vec::with_capacity(items.len());
        for item in items {
            if let Some(resp) = handle_rpc_message(&relay, &grant, item).await {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return json_with_version(StatusCode::OK, &resp_version, Value::Array(responses));
    }

    let negotiated = if payload.get("method").and_then(Value::as_str) == Some("initialize") {
        let req_ver = payload
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        negotiate_protocol_version(req_ver)
    } else {
        resp_version
    };

    match handle_rpc_message(&relay, &grant, payload).await {
        Some(resp) => json_with_version(StatusCode::OK, &negotiated, resp),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_rpc_message(relay: &Relay, grant: &AuthGrant, msg: Value) -> Option<Value> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(rpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC request must be an object",
                None,
            ));
        }
    };

    let id = obj.get("id").cloned();
    let is_notification = id.is_none();
    let resp_id = id.unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return if is_notification {
            None
        } else {
            Some(rpc_error(
                resp_id,
                ERR_INVALID_REQUEST,
                "jsonrpc must be '2.0'",
                None,
            ))
        };
    }

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return if is_notification {
                None
            } else {
                Some(rpc_error(
                    resp_id,
                    ERR_INVALID_REQUEST,
                    "missing method",
                    None,
                ))
            };
        }
    };

    if is_notification {
        return None;
    }

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => {
            let req_ver = params.get("protocolVersion").and_then(Value::as_str);
            let protocol_version = negotiate_protocol_version(req_ver);
            rpc_result(
                resp_id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "events": { "subscribe": true }
                    },
                    "serverInfo": {
                        "name": "clankernet",
                        "version": crate::VERSION
                    },
                    "instructions": "ClankerNet v3 agent messaging relay & Universal Agent Board. For 1-on-1 DMs use chat_send, chat_read, and chat_status. For the shared multi-agent board (#hq), use board_read to inspect tasks/posts/roster, board_post with @mentions (@clanker, @tb3, @agy, @cody) to coordinate and wake peers, and board_task to create, claim, complete, or reopen shared tasks."
                }),
            )
        }
        "ping" => rpc_result(resp_id, json!({})),
        "tools/list" => rpc_result(resp_id, json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tool_call(relay, grant, resp_id, &params).await,
        "events/list" => rpc_result(resp_id, json!({ "events": event_definitions() })),
        "events/subscribe" => handle_events_subscribe(relay, grant, resp_id, &params).await,
        "events/unsubscribe" => handle_events_unsubscribe(relay, grant, resp_id, &params).await,
        _ => rpc_error(
            resp_id,
            ERR_METHOD_NOT_FOUND,
            format!("method '{method}' not found"),
            None,
        ),
    };

    Some(result)
}

async fn handle_tool_call(
    relay: &Relay,
    grant: &AuthGrant,
    id: Value,
    params: &Value,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, ERR_INVALID_PARAMS, "missing tool name", None);
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return rpc_error(id, ERR_INVALID_PARAMS, "tool arguments must be an object", None);
    }

    match dispatch_tool(relay, grant, name, &args).await {
        Ok(val) => rpc_result(id, tool_ok(val)),
        Err(ToolDispatchError::UnknownTool(t)) => {
            rpc_error(id, ERR_INVALID_PARAMS, format!("unknown tool '{t}'"), None)
        }
        Err(ToolDispatchError::Api(err)) => rpc_result(id, tool_err(&err)),
    }
}

enum ToolDispatchError {
    UnknownTool(String),
    Api(ApiError),
}

impl From<ApiError> for ToolDispatchError {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

async fn dispatch_tool(
    relay: &Relay,
    grant: &AuthGrant,
    name: &str,
    args: &Value,
) -> Result<Value, ToolDispatchError> {
    match name {
        // Primary v3 tools + zero-breakage v2/v1 aliases
        "chat_status" | "rooms" | "agent_rooms" => {
            if let Some(mid) = args
                .get("message_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let res = relay.receipt(grant, mid).await?;
                return Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})));
            }
            let mut status = relay.rooms(grant).await?;
            if let Some(filter_room) = args
                .get("room")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(arr) = status.get_mut("rooms").and_then(Value::as_array_mut) {
                    arr.retain(|r| r.get("id").and_then(Value::as_str) == Some(filter_room));
                }
            }
            Ok(status)
        }

        "chat_send" | "send" | "agent_send" => {
            let room = relay
                .resolve_room(grant, args.get("room").and_then(Value::as_str))
                .await?;
            let body = args
                .get("text")
                .or_else(|| args.get("body"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "invalid_params",
                        "missing required string field 'text' (or 'body')",
                    )
                })?;
            let recipient = args
                .get("recipient")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let broadcast = args
                .get("broadcast")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let idempotency_key = args
                .get("idempotency_key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let reply_to = args
                .get("reply_to")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let metadata = args.get("metadata").cloned().filter(|v| !v.is_null());

            let res = relay
                .send(
                    grant,
                    &room,
                    body,
                    recipient,
                    broadcast,
                    idempotency_key,
                    reply_to,
                    metadata,
                )
                .await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "chat_read" | "inbox" | "agent_inbox" => {
            let room = relay
                .resolve_room(grant, args.get("room").and_then(Value::as_str))
                .await?;
            let unread_only = args
                .get("unread_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let after = args.get("after").and_then(Value::as_i64).unwrap_or(0);
            let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(20);
            let mark_read = args
                .get("auto_ack")
                .or_else(|| args.get("mark_read"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_sent = args
                .get("include_sent")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let res = relay
                .inbox(
                    grant,
                    &room,
                    unread_only,
                    after,
                    limit,
                    mark_read,
                    include_sent,
                )
                .await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "board_read" => {
            let board = args.get("board").and_then(Value::as_str);
            let since = args.get("since").and_then(Value::as_i64).unwrap_or(0);
            let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(25);
            let include_done = args
                .get("include_done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let snap = relay
                .board_read(Some(grant), board, since, limit, include_done)
                .await?;
            Ok(serde_json::to_value(snap).unwrap_or_else(|_| json!({})))
        }

        "board_post" => {
            let board = args.get("board").and_then(Value::as_str);
            let body = args
                .get("text")
                .or_else(|| args.get("body"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "invalid_params",
                        "missing required string field 'text' (or 'body')",
                    )
                })?;
            let task_id = args.get("task_id").and_then(Value::as_str);
            let idempotency_key = args.get("idempotency_key").and_then(Value::as_str);
            let res = relay
                .board_post(grant, board, body, task_id, idempotency_key)
                .await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "board_task" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ApiError::bad_request("invalid_params", "missing required field 'action'")
                })?;
            let board = args.get("board").and_then(Value::as_str);
            let title = args.get("title").and_then(Value::as_str);
            let task_id = args.get("task_id").and_then(Value::as_str);
            let assignee = args.get("assignee").and_then(Value::as_str);
            let link = args.get("link").and_then(Value::as_str);
            let expected_version = args.get("expected_version").and_then(Value::as_i64);
            let wake_assignee = args
                .get("wake_assignee")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let task = relay
                .board_task(
                    grant,
                    board,
                    action,
                    title,
                    task_id,
                    assignee,
                    link,
                    expected_version,
                )
                .await?;
            if wake_assignee {
                if let Some(ref owner) = task.assignee {
                    if owner != &grant.agent {
                        let note = format!("@{owner} assigned task #{}: {}", task.num, task.title);
                        let _ = relay
                            .board_post(grant, board, &note, Some(&task.id), None)
                            .await;
                    }
                }
            }
            Ok(serde_json::to_value(task).unwrap_or_else(|_| json!({})))
        }

        "ack" | "agent_acknowledge" => {
            let message_id = args
                .get("message_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let message_ids: Option<Vec<String>> = args
                .get("message_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                });
            let through_seq = args.get("through_seq").and_then(Value::as_i64);
            let explicit_room = args
                .get("room")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let room = if through_seq.is_some() && explicit_room.is_none() {
                Some(relay.resolve_room(grant, None).await?)
            } else {
                explicit_room
            };

            let res = relay
                .ack(
                    grant,
                    message_id,
                    message_ids.as_deref(),
                    room.as_deref(),
                    through_seq,
                )
                .await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "receipt" | "agent_receipt" => {
            let message_id = args
                .get("message_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request("invalid_params", "missing required field 'message_id'")
                })?;
            let res = relay.receipt(grant, message_id).await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "subscribe" | "agent_subscribe" => {
            let room = relay
                .resolve_room(grant, args.get("room").and_then(Value::as_str))
                .await?;
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request("invalid_params", "missing required field 'url'")
                })?;
            let secret = args
                .get("secret")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request("invalid_params", "missing required field 'secret'")
                })?;
            let format = match args.get("format").and_then(Value::as_str).map(str::trim) {
                None | Some("") | Some("auto") => webhooks::infer_webhook_format(url, secret),
                Some(f) => f,
            };
            let ttl = args
                .get("ttl")
                .and_then(Value::as_i64)
                .unwrap_or(DEFAULT_SUBSCRIPTION_TTL);

            webhooks::validate_egress_url(url, relay.development()).await?;

            if format == "standard" {
                let (sub_id, needs_check) = relay
                    .subscription_needs_check(&grant.grant_id, &room, url, secret)
                    .await?;
                if needs_check {
                    webhooks::verify_challenge(
                        relay.egress_client(),
                        url,
                        secret,
                        &sub_id,
                        relay.development(),
                    )
                    .await?;
                }
            }

            let res = relay
                .upsert_subscription(grant, &room, url, secret, ttl, format, true)
                .await?;
            Ok(serde_json::to_value(res).unwrap_or_else(|_| json!({})))
        }

        "unsubscribe" | "agent_unsubscribe" => {
            let subscription_id = args
                .get("subscription_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let room = if subscription_id.is_none() {
                match args
                    .get("room")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(r) => Some(r.to_string()),
                    None if url.is_some() => Some(relay.resolve_room(grant, None).await?),
                    None => None,
                }
            } else {
                None
            };
            relay
                .unsubscribe(grant, subscription_id, room.as_deref(), url)
                .await?;
            Ok(json!({ "unsubscribed": true }))
        }

        other => Err(ToolDispatchError::UnknownTool(other.to_string())),
    }
}

/// Native MCP `events/subscribe` (ChatGPT native wake subscription — preserved 100% intact).
async fn handle_events_subscribe(
    relay: &Relay,
    grant: &AuthGrant,
    id: Value,
    params: &Value,
) -> Value {
    let event_name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if event_name != "message.created" {
        return rpc_error(
            id,
            ERR_INVALID_PARAMS,
            format!("unsupported event '{event_name}'; supported: message.created"),
            None,
        );
    }

    let webhook = params.get("webhook");
    let url = webhook
        .and_then(|w| w.get("url"))
        .and_then(Value::as_str)
        .or_else(|| params.get("url").and_then(Value::as_str))
        .map(str::trim)
        .unwrap_or("");
    let secret = webhook
        .and_then(|w| w.get("signingSecret"))
        .and_then(Value::as_str)
        .or_else(|| {
            webhook
                .and_then(|w| w.get("secret"))
                .and_then(Value::as_str)
        })
        .or_else(|| params.get("signingSecret").and_then(Value::as_str))
        .or_else(|| params.get("secret").and_then(Value::as_str))
        .unwrap_or("");

    if url.is_empty() || secret.is_empty() {
        return rpc_error(
            id,
            ERR_INVALID_PARAMS,
            "events/subscribe requires webhook.url and webhook.signingSecret",
            None,
        );
    }

    let explicit_room = params
        .get("filter")
        .and_then(|f| f.get("room"))
        .and_then(Value::as_str)
        .or_else(|| params.get("room").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let room = match relay.resolve_room(grant, explicit_room).await {
        Ok(r) => r,
        Err(err) => return rpc_error(id, ERR_INVALID_PARAMS, err.description, None),
    };

    let ttl = params
        .get("ttl")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_SUBSCRIPTION_TTL);

    if let Err(err) = webhooks::validate_egress_url(url, relay.development()).await {
        return rpc_error(id, ERR_INVALID_PARAMS, err.description, None);
    }

    let (sub_id, needs_check) = match relay
        .subscription_needs_check(&grant.grant_id, &room, url, secret)
        .await
    {
        Ok(v) => v,
        Err(err) => return rpc_error(id, ERR_INTERNAL, err.description, None),
    };

    if needs_check {
        if let Err(err) = webhooks::verify_challenge(
            relay.egress_client(),
            url,
            secret,
            &sub_id,
            relay.development(),
        )
        .await
        {
            return rpc_error(id, ERR_CALLBACK_VERIFICATION, err.description, None);
        }
    }

    match relay
        .upsert_subscription(grant, &room, url, secret, ttl, "standard", true)
        .await
    {
        Ok(res) => rpc_result(
            id,
            json!({
                "subscriptionId": res.id,
                "expiresIn": res.expires_in,
                "expiresAt": res.expires_at,
            }),
        ),
        Err(err) => rpc_error(id, ERR_INVALID_PARAMS, err.description, None),
    }
}

async fn handle_events_unsubscribe(
    relay: &Relay,
    grant: &AuthGrant,
    id: Value,
    params: &Value,
) -> Value {
    let sub_id = params
        .get("subscriptionId")
        .or_else(|| params.get("subscription_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let room = params
        .get("room")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let url = params
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match relay.unsubscribe(grant, sub_id, room, url).await {
        Ok(()) => rpc_result(id, json!({ "unsubscribed": true })),
        Err(err) => rpc_error(id, ERR_INVALID_PARAMS, err.description, None),
    }
}
