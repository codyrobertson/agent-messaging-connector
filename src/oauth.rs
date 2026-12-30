use std::collections::HashMap;

use axum::{
    extract::{Form, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::crypto;
use crate::relay::Relay;
use crate::types::{ApiError, OAuthClient, OAUTH_REQ_TTL, SCOPES};
use crate::ui;
use crate::webhooks;

const MAX_REDIRECT_URIS: usize = 16;
const MAX_URL_LEN: usize = 2048;
const MAX_STATE_LEN: usize = 512;
const MAX_CLIENT_NAME_LEN: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizeState {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    resource: String,
    scope: String,
    code_challenge: String,
    #[serde(default)]
    state: Option<String>,
    exp: f64,
}

#[derive(Debug, Clone, Deserialize)]
struct AuthCodePayload {
    client_id: String,
    redirect_uri: String,
    resource: String,
    scopes: Vec<String>,
    code_challenge: String,
}

fn issuer_url(relay: &Relay) -> String {
    relay.public_url().trim_end_matches('/').to_string()
}

fn resource_url(relay: &Relay) -> String {
    format!("{}/mcp", issuer_url(relay))
}

fn normalize_resource(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn validate_redirect_uri(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            "redirect_uri must be between 1 and 2048 characters",
        ));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            "redirect_uri must not contain control characters or whitespace",
        ));
    }
    let parsed = Url::parse(raw).map_err(|_| {
        ApiError::bad_request("invalid_redirect_uri", format!("invalid redirect_uri '{raw}'"))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            "redirect_uri must not contain userinfo credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            "redirect_uri must not contain a fragment",
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().unwrap_or("").is_empty() {
                return Err(ApiError::bad_request(
                    "invalid_redirect_uri",
                    "https redirect_uri must have a host",
                ));
            }
        }
        "http" => {
            let host = parsed.host_str().unwrap_or("");
            if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
                return Err(ApiError::bad_request(
                    "invalid_redirect_uri",
                    "http redirect_uri is only permitted for 127.0.0.1, localhost, or [::1]",
                ));
            }
        }
        other => {
            return Err(ApiError::bad_request(
                "invalid_redirect_uri",
                format!("unsupported redirect_uri scheme '{other}'; use https:// or loopback http://"),
            ));
        }
    }
    Ok(raw.to_string())
}

fn validate_pkce_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn parse_and_validate_scopes(raw: Option<&str>) -> Result<Vec<String>, ApiError> {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return Ok(SCOPES.iter().map(|s| (*s).to_string()).collect());
    }
    let mut out = Vec::new();
    for s in trimmed.split_ascii_whitespace() {
        if !SCOPES.contains(&s) {
            return Err(ApiError::bad_request(
                "invalid_scope",
                format!(
                    "unsupported scope '{s}'; supported scopes are: {}",
                    SCOPES.join(", ")
                ),
            ));
        }
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

fn html_response(status: StatusCode, body: String) -> Response {
    (status, Html(body)).into_response()
}

fn percent_decode_form_component(s: &str) -> String {
    // RFC 6749 §2.3.1 requires application/x-www-form-urlencoded decoding for Basic auth credentials.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct ClientCredentials {
    client_id: Option<String>,
    client_secret: Option<String>,
    used_basic: bool,
}

fn extract_client_credentials(
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> Result<ClientCredentials, ApiError> {
    let basic_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("basic") {
                Some(rest.trim())
            } else {
                None
            }
        });

    let form_id = params
        .get("client_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let form_secret = params
        .get("client_secret")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(b64) = basic_header {
        if form_secret.is_some() {
            return Err(ApiError::bad_request(
                "invalid_request",
                "do not supply both HTTP Basic authentication and form client_secret",
            ));
        }
        let decoded = general_purpose::STANDARD.decode(b64).map_err(|_| {
            ApiError::unauthorized("invalid_client", "invalid HTTP Basic Authorization header")
                .with_www_authenticate(r#"Basic realm="clankernet""#.to_string())
        })?;
        let text = String::from_utf8(decoded).map_err(|_| {
            ApiError::unauthorized("invalid_client", "invalid UTF-8 in HTTP Basic credentials")
                .with_www_authenticate(r#"Basic realm="clankernet""#.to_string())
        })?;
        let (raw_id, raw_secret) = text.split_once(':').ok_or_else(|| {
            ApiError::unauthorized("invalid_client", "HTTP Basic credentials must contain ':'")
                .with_www_authenticate(r#"Basic realm="clankernet""#.to_string())
        })?;
        let id = percent_decode_form_component(raw_id);
        let secret = percent_decode_form_component(raw_secret);
        if let Some(ref fid) = form_id {
            if fid != &id {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "form client_id does not match HTTP Basic client_id",
                ));
            }
        }
        return Ok(ClientCredentials {
            client_id: Some(id),
            client_secret: Some(secret),
            used_basic: true,
        });
    }

    Ok(ClientCredentials {
        client_id: form_id,
        client_secret: form_secret,
        used_basic: false,
    })
}

fn verify_client_auth(client: &OAuthClient, creds: &ClientCredentials) -> Result<(), ApiError> {
    match client.auth_method.as_str() {
        "none" => Ok(()),
        "client_secret_basic" | "client_secret_post" => {
            let expected_hash = client.secret_hash.as_deref().ok_or_else(|| {
                ApiError::unauthorized("invalid_client", "client secret is not configured")
            })?;
            if client.auth_method == "client_secret_basic" && !creds.used_basic {
                return Err(ApiError::unauthorized(
                    "invalid_client",
                    "client must authenticate using HTTP Basic auth",
                )
                .with_www_authenticate(r#"Basic realm="clankernet""#.to_string()));
            }
            let provided = creds.client_secret.as_deref().ok_or_else(|| {
                ApiError::unauthorized("invalid_client", "client_secret is required")
            })?;
            let actual_hash = crypto::sha256_hex(provided);
            if !crypto::constant_time_eq(actual_hash.as_bytes(), expected_hash.as_bytes()) {
                return Err(ApiError::unauthorized(
                    "invalid_client",
                    "invalid client_secret",
                ));
            }
            Ok(())
        }
        other => Err(ApiError::internal(format!(
            "unsupported client auth method '{other}'"
        ))),
    }
}

/// RFC 9728 OAuth Protected Resource Metadata.
pub async fn protected_resource_metadata(State(relay): State<Relay>) -> Json<Value> {
    let issuer = issuer_url(&relay);
    let resource = resource_url(&relay);
    Json(json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "scopes_supported": SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "ClankerNet MCP Relay"
    }))
}

/// RFC 8414 OAuth Authorization Server Metadata (and OpenID Connect discovery alias).
pub async fn authorization_server_metadata(State(relay): State<Relay>) -> Json<Value> {
    let issuer = issuer_url(&relay);
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": SCOPES,
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true
    }))
}

/// RFC 7591 Dynamic Client Registration.
pub async fn register_client(
    State(relay): State<Relay>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let obj = body.as_object().ok_or_else(|| {
        ApiError::bad_request("invalid_client_metadata", "request body must be a JSON object")
    })?;

    let raw_redirects = obj
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ApiError::bad_request(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty array of URLs",
            )
        })?;
    if raw_redirects.is_empty() || raw_redirects.len() > MAX_REDIRECT_URIS {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            format!("redirect_uris must contain between 1 and {MAX_REDIRECT_URIS} URIs"),
        ));
    }

    let mut redirect_uris = Vec::with_capacity(raw_redirects.len());
    for item in raw_redirects {
        let s = item.as_str().ok_or_else(|| {
            ApiError::bad_request("invalid_redirect_uri", "each redirect_uri must be a string")
        })?;
        let validated = validate_redirect_uri(s)?;
        if !redirect_uris.iter().any(|u| u == &validated) {
            redirect_uris.push(validated);
        }
    }

    let auth_method = obj
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(
        auth_method,
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return Err(ApiError::bad_request(
            "invalid_client_metadata",
            format!(
                "unsupported token_endpoint_auth_method '{auth_method}'; use 'none', 'client_secret_post', or 'client_secret_basic'"
            ),
        ));
    }

    let grant_types: Vec<String> = match obj.get("grant_types") {
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                ApiError::bad_request("invalid_client_metadata", "grant_types must be an array")
            })?;
            let list: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            if list.len() != arr.len() || !list.iter().any(|g| g == "authorization_code") {
                return Err(ApiError::bad_request(
                    "invalid_client_metadata",
                    "grant_types must contain strings including 'authorization_code'",
                ));
            }
            list
        }
        None => vec!["authorization_code".to_string(), "refresh_token".to_string()],
    };

    let response_types: Vec<String> = match obj.get("response_types") {
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                ApiError::bad_request("invalid_client_metadata", "response_types must be an array")
            })?;
            let list: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            if list.len() != arr.len() || !list.iter().any(|r| r == "code") {
                return Err(ApiError::bad_request(
                    "invalid_client_metadata",
                    "response_types must contain strings including 'code'",
                ));
            }
            list
        }
        None => vec!["code".to_string()],
    };

    let name = obj
        .get("client_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .take(MAX_CLIENT_NAME_LEN)
        .collect::<String>();

    let client_id = format!("dcr_{}", crypto::fresh_token());
    let now = crypto::now_secs();
    let (plain_secret, secret_hash) = if auth_method == "none" {
        (None, None)
    } else {
        let s = crypto::fresh_token();
        let h = crypto::sha256_hex(&s);
        (Some(s), Some(h))
    };

    let client = OAuthClient {
        id: client_id.clone(),
        name: name.clone(),
        kind: "dcr".to_string(),
        redirect_uris: redirect_uris.clone(),
        auth_method: auth_method.to_string(),
        secret_hash,
        created: now,
    };
    relay.save_oauth_client(&client)?;

    let mut resp = json!({
        "client_id": client_id,
        "client_name": name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": auth_method,
        "client_id_issued_at": now as i64,
    });
    if let Some(secret) = plain_secret {
        resp["client_secret"] = Value::String(secret);
        resp["client_secret_expires_at"] = json!(0);
    }

    Ok((StatusCode::CREATED, Json(resp)))
}

/// Stateless OAuth 2.1 authorization prompt (`GET /oauth/authorize`).
pub async fn authorize_get(
    State(relay): State<Relay>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let response_type = params
        .get("response_type")
        .map(String::as_str)
        .unwrap_or("");
    if response_type != "code" {
        return Err(ApiError::bad_request(
            "unsupported_response_type",
            "response_type must be 'code'",
        ));
    }

    let client_id = params
        .get("client_id")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("invalid_request", "missing client_id"))?;

    let redirect_uri = params
        .get("redirect_uri")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("invalid_request", "missing redirect_uri"))?;

    let challenge_method = params
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("");
    if challenge_method != "S256" {
        return Err(ApiError::bad_request(
            "invalid_request",
            "code_challenge_method must be 'S256'",
        ));
    }

    let code_challenge = params
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("");
    if !validate_pkce_challenge(code_challenge) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "code_challenge must be a 43-character base64url SHA-256 digest",
        ));
    }

    let default_resource = resource_url(&relay);
    let resource = match params
        .get("resource")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => {
            if normalize_resource(r) != normalize_resource(&default_resource) {
                return Err(ApiError::bad_request(
                    "invalid_target",
                    format!("resource must be '{default_resource}'"),
                ));
            }
            default_resource.clone()
        }
        None => default_resource.clone(),
    };

    let scopes = parse_and_validate_scopes(params.get("scope").map(String::as_str))?;

    let state = match params.get("state").map(String::as_str) {
        Some(s) if s.len() > MAX_STATE_LEN => {
            return Err(ApiError::bad_request(
                "invalid_request",
                format!("state must not exceed {MAX_STATE_LEN} characters"),
            ));
        }
        Some(s) if !s.is_empty() => Some(s.to_string()),
        _ => None,
    };

    let is_cimd_candidate = client_id.starts_with("https://")
        || (relay.development() && client_id.starts_with("http://127.0.0.1"));

    let mut client = match relay.get_oauth_client(client_id)? {
        Some(c) => c,
        None if is_cimd_candidate => {
            let fetched = webhooks::verify_cimd(
                relay.egress_client(),
                client_id,
                redirect_uri,
                relay.development(),
            )
            .await?;
            relay.save_oauth_client(&fetched)?;
            fetched
        }
        None => {
            return Err(ApiError::bad_request(
                "invalid_client",
                format!("unknown client_id '{client_id}'; register via /oauth/register or use an HTTPS CIMD URL"),
            ));
        }
    };

    if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        if client.kind == "cimd" && is_cimd_candidate {
            // Re-fetch CIMD metadata once to pick up rotated/added redirect URIs.
            let refreshed = webhooks::verify_cimd(
                relay.egress_client(),
                client_id,
                redirect_uri,
                relay.development(),
            )
            .await?;
            relay.save_oauth_client(&refreshed)?;
            client = refreshed;
        } else {
            return Err(ApiError::bad_request(
                "invalid_request",
                format!("redirect_uri '{redirect_uri}' is not registered for client '{client_id}'"),
            ));
        }
    }

    let client_name = if client.name.trim().is_empty() {
        client.id.clone()
    } else {
        client.name.clone()
    };

    let auth_state = AuthorizeState {
        client_id: client.id.clone(),
        client_name: client_name.clone(),
        redirect_uri: redirect_uri.to_string(),
        resource,
        scope: scopes.join(" "),
        code_challenge: code_challenge.to_string(),
        state,
        exp: crypto::now_secs() + OAUTH_REQ_TTL as f64,
    };
    let state_token = crypto::seal_stateless(relay.signing_key(), &auth_state)?;

    let html = ui::render_authorize_page(&client_name, &client.id, &scopes, &state_token, None);
    Ok(html_response(StatusCode::OK, html))
}

/// Stateless OAuth 2.1 authorization submission (`POST /oauth/authorize`).
pub async fn authorize_post(
    State(relay): State<Relay>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let state_token = form
        .get("request")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("invalid_request", "missing authorization state token"))?;

    let auth_state: AuthorizeState = crypto::open_stateless(relay.signing_key(), state_token)?;
    if auth_state.exp <= crypto::now_secs() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "authorization request expired; please restart sign-in",
        ));
    }

    let scopes = parse_and_validate_scopes(Some(&auth_state.scope))?;
    let invitation = form
        .get("invitation")
        .map(String::as_str)
        .map(str::trim)
        .unwrap_or("");

    if invitation.is_empty() {
        let html = ui::render_authorize_page(
            &auth_state.client_name,
            &auth_state.client_id,
            &scopes,
            state_token,
            Some("Please enter your one-time invitation code."),
        );
        return Ok(html_response(StatusCode::BAD_REQUEST, html));
    }

    let payload_json = serde_json::to_string(&json!({
        "client_id": auth_state.client_id,
        "redirect_uri": auth_state.redirect_uri,
        "resource": auth_state.resource,
        "scopes": scopes,
        "code_challenge": auth_state.code_challenge,
    }))
    .map_err(|_| ApiError::internal("failed to serialize authorization code payload"))?;

    let (code, _agent, _granted) =
        match relay.consume_invite_create_code(invitation, &scopes, &payload_json) {
            Ok(res) => res,
            Err(err) => {
                let html = ui::render_authorize_page(
                    &auth_state.client_name,
                    &auth_state.client_id,
                    &scopes,
                    state_token,
                    Some(&err.description),
                );
                return Ok(html_response(StatusCode::BAD_REQUEST, html));
            }
        };

    let mut target = Url::parse(&auth_state.redirect_uri).map_err(|_| {
        ApiError::bad_request("invalid_request", "stored redirect_uri is invalid")
    })?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &code);
        pairs.append_pair("iss", &issuer_url(&relay));
        if let Some(ref st) = auth_state.state {
            pairs.append_pair("state", st);
        }
    }

    Ok(Redirect::to(target.as_str()).into_response())
}

/// OAuth 2.1 token endpoint (`POST /oauth/token`).
pub async fn token(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let creds = extract_client_credentials(&headers, &params)?;
    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");

    match grant_type {
        "authorization_code" => {
            let code = params
                .get("code")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::bad_request("invalid_request", "missing code"))?;
            let verifier = params
                .get("code_verifier")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::bad_request("invalid_request", "missing code_verifier"))?;

            if !validate_pkce_verifier(verifier) {
                return Err(ApiError::bad_request(
                    "invalid_grant",
                    "code_verifier must be 43-128 unreserved characters",
                ));
            }

            let (agent, payload_json) = relay.exchange_auth_code(code)?;
            let payload: AuthCodePayload = serde_json::from_str(&payload_json).map_err(|_| {
                ApiError::internal("stored authorization code payload is corrupt")
            })?;

            let req_client_id = creds
                .client_id
                .as_deref()
                .ok_or_else(ApiError::invalid_client_missing)?;
            if req_client_id != payload.client_id {
                return Err(ApiError::bad_request(
                    "invalid_grant",
                    "authorization code was issued to a different client_id",
                ));
            }

            let client = relay
                .get_oauth_client(req_client_id)?
                .ok_or_else(|| ApiError::unauthorized("invalid_client", "unknown client_id"))?;
            verify_client_auth(&client, &creds)?;

            if let Some(redirect) = params.get("redirect_uri").map(String::as_str).filter(|s| !s.is_empty()) {
                if redirect != payload.redirect_uri {
                    return Err(ApiError::bad_request(
                        "invalid_grant",
                        "redirect_uri does not match authorization request",
                    ));
                }
            }

            let default_resource = resource_url(&relay);
            if let Some(res) = params.get("resource").map(String::as_str).filter(|s| !s.is_empty()) {
                if normalize_resource(res) != normalize_resource(&payload.resource)
                    || normalize_resource(res) != normalize_resource(&default_resource)
                {
                    return Err(ApiError::bad_request(
                        "invalid_target",
                        format!("resource must be '{default_resource}'"),
                    ));
                }
            }

            let computed = crypto::pkce_s256(verifier);
            if !crypto::constant_time_eq(computed.as_bytes(), payload.code_challenge.as_bytes()) {
                return Err(ApiError::bad_request(
                    "invalid_grant",
                    "PKCE code_verifier does not match code_challenge",
                ));
            }

            let tokens = relay.issue_oauth_tokens(&agent, &payload.client_id, &payload.scopes)?;
            Ok(Json(tokens))
        }
        "refresh_token" => {
            let refresh_token = params
                .get("refresh_token")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::bad_request("invalid_request", "missing refresh_token"))?;

            let req_client_id = creds
                .client_id
                .as_deref()
                .ok_or_else(ApiError::invalid_client_missing)?;

            let client = relay
                .get_oauth_client(req_client_id)?
                .ok_or_else(|| ApiError::unauthorized("invalid_client", "unknown client_id"))?;
            verify_client_auth(&client, &creds)?;

            let tokens = relay.rotate_refresh_token(refresh_token, req_client_id)?;
            Ok(Json(tokens))
        }
        "" => Err(ApiError::bad_request(
            "invalid_request",
            "missing grant_type",
        )),
        other => Err(ApiError::bad_request(
            "unsupported_grant_type",
            format!("unsupported grant_type '{other}'; use 'authorization_code' or 'refresh_token'"),
        )),
    }
}

/// RFC 7009 token revocation endpoint (`POST /oauth/revoke`).
pub async fn revoke(
    State(relay): State<Relay>,
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let creds = extract_client_credentials(&headers, &params)?;
    let token = params
        .get("token")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("invalid_request", "missing token"))?;

    if let Some(ref client_id) = creds.client_id {
        let client = relay
            .get_oauth_client(client_id)?
            .ok_or_else(|| ApiError::unauthorized("invalid_client", "unknown client_id"))?;
        verify_client_auth(&client, &creds)?;
    }

    relay.revoke_token(creds.client_id.as_deref(), token)?;
    Ok(Json(json!({ "ok": true })))
}

trait ApiErrorExt {
    fn invalid_client_missing() -> ApiError;
}

impl ApiErrorExt for ApiError {
    fn invalid_client_missing() -> ApiError {
        ApiError::unauthorized("invalid_client", "client_id is required")
    }
}
