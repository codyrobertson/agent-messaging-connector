use base64::{engine::general_purpose, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::types::ApiError;

type HmacSha256 = Hmac<Sha256>;

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Format Unix epoch seconds as an ISO-8601 / RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(secs: f64) -> String {
    let total = secs.floor() as i64;
    let days = total.div_euclid(86_400);
    let secs_of_day = total.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact Gregorian proleptic calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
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
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn pkce_s256(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

pub fn validate_standard_webhook_secret(secret: &str) -> Result<Vec<u8>, ApiError> {
    let encoded = secret.strip_prefix("whsec_").ok_or_else(|| {
        ApiError::bad_request("invalid_secret", "standard webhook secret must start with 'whsec_'")
    })?;
    let key = general_purpose::STANDARD.decode(encoded).map_err(|_| {
        ApiError::bad_request("invalid_secret", "standard webhook secret must be valid base64")
    })?;
    if !(24..=64).contains(&key.len()) {
        return Err(ApiError::bad_request(
            "invalid_secret",
            "standard webhook secret must decode to 24..64 bytes",
        ));
    }
    Ok(key)
}

pub fn standard_webhook_signature(
    secret: &str,
    event_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, ApiError> {
    let key = validate_standard_webhook_secret(secret)?;
    let mut mac = HmacSha256::new_from_slice(&key)
        .map_err(|_| ApiError::internal("hmac initialization failed"))?;
    mac.update(format!("{event_id}.{timestamp}.").as_bytes());
    mac.update(body);
    let sig = general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    Ok(format!("v1,{sig}"))
}

pub fn hmac_sha256_signature(secret: &str, body: &[u8]) -> Result<String, ApiError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| ApiError::internal("hmac initialization failed"))?;
    mac.update(body);
    Ok(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
}

/// Seal a JSON payload into a stateless HMAC-SHA256 signed token: `<b64url(json)>.<b64url(mac)>`.
pub fn seal_stateless<T: Serialize>(secret: &[u8], payload: &T) -> Result<String, ApiError> {
    let json = serde_json::to_vec(payload)
        .map_err(|_| ApiError::internal("failed to serialize stateless token"))?;
    let encoded = general_purpose::URL_SAFE_NO_PAD.encode(&json);
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| ApiError::internal("hmac initialization failed"))?;
    mac.update(encoded.as_bytes());
    let sig = general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{encoded}.{sig}"))
}

/// Verify and decode a stateless HMAC-SHA256 signed token.
pub fn open_stateless<T: DeserializeOwned>(secret: &[u8], token: &str) -> Result<T, ApiError> {
    let (encoded, sig_b64) = token
        .split_once('.')
        .ok_or_else(|| ApiError::bad_request("invalid_request", "malformed authorization state token"))?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| ApiError::internal("hmac initialization failed"))?;
    mac.update(encoded.as_bytes());
    let expected = general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    if !constant_time_eq(expected.as_bytes(), sig_b64.as_bytes()) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "invalid authorization state signature",
        ));
    }
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ApiError::bad_request("invalid_request", "corrupt authorization state payload"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::bad_request("invalid_request", "unreadable authorization state payload"))
}

pub fn validate_id(id: &str, kind: &str) -> Result<(), ApiError> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && id.as_bytes()[0].is_ascii_alphanumeric();
    if !ok {
        return Err(ApiError::bad_request(
            "invalid_id",
            format!("{kind} must be 1-64 chars matching [A-Za-z0-9][A-Za-z0-9._-]*"),
        ));
    }
    Ok(())
}

pub fn canonical_json(value: &serde_json::Value) -> String {
    fn sort_val(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut btree = serde_json::Map::new();
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort();
                for k in keys {
                    btree.insert(k.clone(), sort_val(&map[k]));
                }
                serde_json::Value::Object(btree)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(sort_val).collect())
            }
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_val(value)).unwrap_or_default()
}
