use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    aead::Aead,
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::types::ApiError;

type HmacSha256 = Hmac<Sha256>;

pub const STATELESS_TOKEN_PREFIX: &str = "cn3.";
pub const ADMIN_COOKIE_PREFIX: &str = "cnadm.";
const ENC_V1_PREFIX: &str = "enc:v1:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAccessClaims {
    pub v: u8,
    pub grant_id: String,
    pub agent: String,
    pub agent_name: String,
    pub client: String,
    pub kind: String,
    pub scopes: Vec<String>,
    pub epoch: i64,
    pub aud: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSessionClaims {
    pub iat: i64,
    pub exp: i64,
    pub nonce: String,
}

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn derive_key_32(material: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(material.as_bytes());
    let out = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

pub fn fresh_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn pkce_s256(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

pub fn seal_stateless<T: Serialize>(key: &[u8], payload: &T) -> Result<String, ApiError> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|_| ApiError::internal("failed to serialize signed token"))?;
    let payload_b64 = general_purpose::URL_SAFE_NO_PAD.encode(&json_bytes);
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| ApiError::internal("invalid signing key"))?;
    mac.update(payload_b64.as_bytes());
    let sig = mac.finalize().into_bytes();
    let sig_b64 = general_purpose::URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{payload_b64}.{sig_b64}"))
}

pub fn open_stateless<T: DeserializeOwned>(key: &[u8], token: &str) -> Result<T, ApiError> {
    let (payload_b64, sig_b64) = token
        .split_once('.')
        .ok_or_else(|| ApiError::bad_request("invalid_request", "malformed signed state token"))?;

    let provided_sig = general_purpose::URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ApiError::bad_request("invalid_request", "invalid state token signature"))?;

    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| ApiError::internal("invalid signing key"))?;
    mac.update(payload_b64.as_bytes());
    let expected_sig = mac.finalize().into_bytes();

    if !constant_time_eq(expected_sig.as_slice(), &provided_sig) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "state token signature mismatch",
        ));
    }

    let payload_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ApiError::bad_request("invalid_request", "corrupt state token payload"))?;

    serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::bad_request("invalid_request", "invalid state token payload"))
}

pub fn issue_stateless_access_token(
    signing_key: &[u8],
    claims: &SignedAccessClaims,
) -> Result<String, ApiError> {
    let sealed = seal_stateless(signing_key, claims)?;
    Ok(format!("{STATELESS_TOKEN_PREFIX}{sealed}"))
}

/// Verifies a `cn3.` stateless access token. Returns `None` for legacy opaque tokens so
/// callers can fall back to Postgres `tokens` lookup with zero breakage.
pub fn verify_stateless_access_token(
    signing_key: &[u8],
    token: &str,
    expected_aud: &str,
) -> Option<Result<SignedAccessClaims, ApiError>> {
    let rest = token.strip_prefix(STATELESS_TOKEN_PREFIX)?;
    let claims: SignedAccessClaims = match open_stateless(signing_key, rest) {
        Ok(c) => c,
        Err(_) => {
            return Some(Err(ApiError::unauthorized(
                "invalid_token",
                "access token signature is invalid",
            )));
        }
    };
    if claims.v != 3 {
        return Some(Err(ApiError::unauthorized(
            "invalid_token",
            "unsupported access token version",
        )));
    }
    if claims.exp as f64 <= now_secs() {
        return Some(Err(ApiError::unauthorized(
            "invalid_token",
            "access token has expired",
        )));
    }
    if claims.aud.trim_end_matches('/') != expected_aud.trim_end_matches('/') {
        return Some(Err(ApiError::unauthorized(
            "invalid_token",
            "access token audience mismatch",
        )));
    }
    Some(Ok(claims))
}

pub fn issue_admin_session_cookie(signing_key: &[u8], ttl_secs: i64) -> Result<String, ApiError> {
    let now = now_secs() as i64;
    let claims = AdminSessionClaims {
        iat: now,
        exp: now + ttl_secs,
        nonce: fresh_token(),
    };
    let sealed = seal_stateless(signing_key, &claims)?;
    Ok(format!("{ADMIN_COOKIE_PREFIX}{sealed}"))
}

pub fn verify_admin_session_cookie(signing_key: &[u8], cookie_val: &str) -> bool {
    let Some(rest) = cookie_val.trim().strip_prefix(ADMIN_COOKIE_PREFIX) else {
        return false;
    };
    let Ok(claims) = open_stateless::<AdminSessionClaims>(signing_key, rest) else {
        return false;
    };
    claims.exp as f64 > now_secs()
}

/// Encrypts a webhook secret at rest with AES-256-GCM.
pub fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> Result<String, ApiError> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    if plaintext.starts_with(ENC_V1_PREFIX) {
        return Ok(plaintext.to_string());
    }
    let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key)
        .map_err(|_| ApiError::internal("invalid encryption key"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| ApiError::internal("failed to encrypt secret"))?;
    let n_b64 = general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes);
    let c_b64 = general_purpose::URL_SAFE_NO_PAD.encode(ct);
    Ok(format!("{ENC_V1_PREFIX}{n_b64}.{c_b64}"))
}

/// Decrypts an AES-256-GCM encrypted secret (or passes through legacy unencrypted strings).
pub fn decrypt_secret(key: &[u8; 32], stored: &str) -> Result<String, ApiError> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let Some(rest) = stored.strip_prefix(ENC_V1_PREFIX) else {
        return Ok(stored.to_string());
    };
    let (n_b64, c_b64) = rest
        .split_once('.')
        .ok_or_else(|| ApiError::internal("corrupt encrypted secret"))?;
    let nonce_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(n_b64)
        .map_err(|_| ApiError::internal("corrupt encrypted secret nonce"))?;
    if nonce_bytes.len() != 12 {
        return Err(ApiError::internal("invalid encrypted secret nonce length"));
    }
    let ct = general_purpose::URL_SAFE_NO_PAD
        .decode(c_b64)
        .map_err(|_| ApiError::internal("corrupt encrypted secret ciphertext"))?;
    let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(key)
        .map_err(|_| ApiError::internal("invalid encryption key"))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
        .map_err(|_| ApiError::internal("failed to decrypt secret (check CLANKER_MASTER_KEY)"))?;
    String::from_utf8(pt).map_err(|_| ApiError::internal("decrypted secret is not UTF-8"))
}

pub fn decode_webhook_key(secret: &str) -> Vec<u8> {
    if let Some(rest) = secret.strip_prefix("whsec_") {
        if let Ok(decoded) = general_purpose::STANDARD.decode(rest) {
            return decoded;
        }
        if let Ok(decoded) = general_purpose::URL_SAFE_NO_PAD.decode(rest) {
            return decoded;
        }
    }
    secret.as_bytes().to_vec()
}

/// Standard Webhooks signature: `v1,<base64(HMAC-SHA256(key, "{id}.{timestamp}.{body}"))>`.
pub fn standard_webhook_signature(
    secret: &str,
    msg_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, ApiError> {
    let key = decode_webhook_key(secret);
    let mut mac =
        HmacSha256::new_from_slice(&key).map_err(|_| ApiError::internal("invalid webhook key"))?;
    mac.update(msg_id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig = general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    Ok(format!("v1,{sig}"))
}

/// Generic GitHub-style signature: `sha256=<hex(HMAC-SHA256(secret, body))>`.
pub fn hmac_sha256_signature(secret: &str, body: &[u8]) -> Result<String, ApiError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| ApiError::internal("invalid webhook key"))?;
    mac.update(body);
    Ok(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
}

/// Deterministic JSON string (sorted object keys) for idempotency fingerprinting.
pub fn canonical_json(value: &Value) -> String {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), sort_value(val));
                }
                let mut out = serde_json::Map::with_capacity(sorted.len());
                for (k, val) in sorted {
                    out.insert(k, val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_value(value)).unwrap_or_default()
}

pub fn validate_id(id: &str, kind: &str) -> Result<(), ApiError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ApiError::bad_request(
            "invalid_id",
            format!("{kind} must be 1..=64 characters"),
        ));
    }
    let valid = id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if !valid || id.starts_with('.') {
        return Err(ApiError::bad_request(
            "invalid_id",
            format!("{kind} must contain only [a-zA-Z0-9._-] and cannot start with '.'"),
        ));
    }
    Ok(())
}

/// Formats a Unix timestamp in seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_secs: f64) -> String {
    let secs = unix_secs.floor() as i64;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
