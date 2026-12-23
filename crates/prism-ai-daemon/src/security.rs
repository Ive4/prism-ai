// SPDX-License-Identifier: MIT

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;

#[derive(Clone)]
pub struct SecurityState {
    pub token: String,
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_allowed_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Strip optional :port (IPv6 bracket notation not expected for IPv4 loopback, reject others).
    let hostname = if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };
    hostname.eq_ignore_ascii_case("127.0.0.1") || hostname.eq_ignore_ascii_case("localhost")
}

pub async fn security_middleware(
    State(sec): State<SecurityState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Strict Host whitelist (prevents DNS rebinding).
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(is_allowed_host)
        .unwrap_or(false);
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden_host", "message": "Invalid Host header" })),
        )
            .into_response();
    }

    // 2. Reject any cross-site/browser Origin header (native clients and CLI omit Origin).
    if req.headers().contains_key(header::ORIGIN) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden_origin", "message": "Origin header rejected" })),
        )
            .into_response();
    }

    // 3. Constant-time 256-bit Bearer token check.
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let authorized = match auth_header {
        Some(value) if value.starts_with("Bearer ") => {
            let provided = &value["Bearer ".len()..];
            ct_eq(provided.as_bytes(), sec.token.as_bytes())
        }
        _ => false,
    };
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "message": "Missing or invalid bearer token" })),
        )
            .into_response();
    }

    next.run(req).await
}
