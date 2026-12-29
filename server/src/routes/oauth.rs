use axum::{
    Router,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Json},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose};
use rand::Rng;
use serde_json::Value;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tower_http::services::ServeFile;

use crate::app_state::AppState;
use std::sync::Arc;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route_service(
            "/.well-known/openid-configuration",
            ServeFile::new("static/auth/OAuth/openid.json"),
        )
        .route("/v1/token", post(generate_token))
        .route("/v1/userinfo", get(serve_userinfo).post(serve_userinfo))
        .route("/v1/authorize", get(serve_authorize))
}

async fn serve_userinfo() -> impl IntoResponse {
    let identity: Value = match tokio::fs::read_to_string("static/user/Users/authenticated.json").await {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|_| serde_json::json!({"id": 1, "name": "Roblox", "displayName": "Roblox"})),
        Err(_) => serde_json::json!({"id": 1, "name": "Roblox", "displayName": "Roblox"}),
    };
    let id = identity.get("id").and_then(|v| v.as_i64()).unwrap_or(1);
    let name = identity.get("name").and_then(|v| v.as_str()).unwrap_or("Roblox");
    Json(serde_json::json!({
        "sub": id.to_string(),
        "name": name,
        "nickname": name,
        "preferred_username": name,
        "profile": format!("https://www.roblox.com/users/{}/profile", id),
        "picture": "http://localhost/headshot",
        "age_bracket": "Age13OrOver",
        "premium": false,
        "roles": [],
        "internal_user": false
    }))
}

/// Serves the embedded-WebView authorization page and sets `.ROBLOSECURITY`
/// directly on the HTML response so WebView2's SetCookie handler caches it.
/// The native `/v1/token` cookie is never seen by WebView2, which left
/// StudioCookieManager without a cached security cookie to persist.
async fn serve_authorize() -> impl IntoResponse {
    let content = match tokio::fs::read_to_string("static/auth/OAuth/authorize.html").await {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to read authorize.html",
            )
                .into_response();
        }
    };
    let cookie = ".ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you-and-to-steal-your-ROBUX-and-items.|offline; Path=/; Domain=localhost; Secure; SameSite=Lax; HttpOnly";
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::SET_COOKIE, cookie),
        ],
        content,
    )
        .into_response()
}

async fn generate_token() -> impl IntoResponse {
    let file_path = PathBuf::from("static/auth/OAuth/token.json");
    let content = match tokio::fs::read_to_string(file_path).await {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to read token.json",
            )
                .into_response();
        }
    };

    let mut token_response: Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to parse token.json",
            )
                .into_response();
        }
    };

    let identity: Value = match tokio::fs::read_to_string("static/user/Users/authenticated.json").await {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|_| serde_json::json!({"id": 1, "name": "Roblox", "displayName": "Roblox"})),
        Err(_) => serde_json::json!({"id": 1, "name": "Roblox", "displayName": "Roblox"}),
    };
    let identity_id = identity.get("id").and_then(|v| v.as_i64()).unwrap_or(1).to_string();
    let identity_name = identity.get("name").and_then(|v| v.as_str()).unwrap_or("Roblox").to_string();

    let epoch_time_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut rng = rand::rng();
    let kid_bytes: [u8; 16] = rng.random();
    let kid = general_purpose::URL_SAFE_NO_PAD.encode(kid_bytes);

    let header = serde_json::json!({
        "alg": "none",
        "kid": kid,
        "typ": "JWT"
    });

    let jti_bytes: [u8; 20] = rng.random();
    let jti = "id.".to_owned() + &hex::encode(jti_bytes);

    let aid_bytes: [u8; 16] = rng.random();
    let aid = hex::encode(aid_bytes);

    let access_token_payload = serde_json::json!({
        "sub": identity_id.clone(),
        "aid": aid,
        "scope": "age:read credentials:read openid:read premium:read profile:read roles:read",
        "jti": jti,
        "nbf": epoch_time_now,
        "exp": epoch_time_now,
        "iat": epoch_time_now,
        "iss": "https://apis.roblox.com/oauth/",
        "aud": "1"
    });

    let id_token_payload = serde_json::json!({
        "sub": identity_id.clone(),
        "name": identity_name.clone(),
        "nickname": identity_name.clone(),
        "preferred_username": identity_name,
        "created_at": epoch_time_now,
        "profile": format!("https://www.roblox.com/users/{}/profile", identity_id),
        "picture":"http://localhost/headshot",
        "id": jti,
        "nonce":"id-roblox","jti":jti,"nbf":epoch_time_now,"exp":epoch_time_now,"iat":epoch_time_now,"iss":"https://apis.roblox.com/oauth/","aud":"1"
    });

    let base64_url_encode =
        |v: &Value| -> String { general_purpose::URL_SAFE_NO_PAD.encode(v.to_string()) };

    let access_token = format!(
        "{}.{}.",
        base64_url_encode(&header),
        base64_url_encode(&access_token_payload)
    );

    let id_token = format!(
        "{}.{}.",
        base64_url_encode(&header),
        base64_url_encode(&id_token_payload)
    );
    token_response["access_token"] = Value::String(access_token.clone());
    token_response["id_token"] = id_token.into();
    let mut response = Json(token_response).into_response();
    response.headers_mut().insert("set-cookie", HeaderValue::from_str(".ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you-and-to-steal-your-ROBUX-and-items.|offline; domain=localhost; expires=Tue, 16-Nov-2055 02:58:32 GMT; path=/; Secure; SameSite=Lax; HttpOnly").unwrap());
    response
}
