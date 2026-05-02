use anyhow::Result;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use base64ct::{Base64UrlUnpadded, Encoding};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tower_sessions::Session;

use crate::{APP_BASE, AppState};

const SESSION_PKCE_VERIFIER_KEY: &str = "pkce_verifier";
pub const KEYCLOAK_BASE: &str = "http://localhost:8080";
pub const REALM: &str = "blog";
pub const CLIENT_ID: &str = "blog";
pub const SESSION_USER_KEY: &str = "user";
const SESSION_STATE_KEY: &str = "oauth_state";

// ────────────────────────────────────────────────────────────────────────────
// JWKS / JWT types
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
pub struct Jwks {
    keys: Vec<JwkKey>,
}

#[derive(Clone, Debug, Deserialize)]
struct JwkKey {
    kid: String,
    n: Option<String>,
    e: Option<String>,
    x5c: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct IdTokenClaims {
    sub: String,
    email: Option<String>,
    preferred_username: Option<String>,
    name: Option<String>,
    exp: usize,
}

// ────────────────────────────────────────────────────────────────────────────
// Session keys
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SessionUser {
    pub sub: String,
    pub username: String,
    pub email: Option<String>,
}

// ────────────────────────────────────────────────────────────────────────────
// Query params
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: String,
    state: Option<String>,
    session_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    hint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    pub id_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: u64,
}

// ────────────────────────────────────────────────────────────────────────────
// Auth start - redirects to Keycloak
// ────────────────────────────────────────────────────────────────────────────

pub async fn handle_auth_start(session: Session, Query(params): Query<StartQuery>) -> Response {
    // CSRF state
    let state_value = format!("{:x}", rand::random::<u64>());
    session.insert(SESSION_STATE_KEY, &state_value).await.ok();

    // PKCE: generate verifier (random 64 bytes → base64url)
    let verifier_bytes: [u8; 64] = rand::random();
    let code_verifier = Base64UrlUnpadded::encode_string(&verifier_bytes);

    // PKCE: challenge = BASE64URL(SHA256(verifier))
    let hash = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = Base64UrlUnpadded::encode_string(&hash);

    // Store verifier in session for use in callback
    session
        .insert(SESSION_PKCE_VERIFIER_KEY, &code_verifier)
        .await
        .ok();

    let mut url = format!(
        "{}/realms/{}/protocol/openid-connect/auth\
         ?client_id={}\
         &redirect_uri={}/auth/callback\
         &response_type=code\
         &scope=openid profile email\
         &state={}\
         &code_challenge={}\
         &code_challenge_method=S256",
        KEYCLOAK_BASE, REALM, CLIENT_ID, APP_BASE, state_value, code_challenge
    );

    if params.hint.as_deref() == Some("passkey") {
        url.push_str("&acr_values=passkey");
    }

    Redirect::temporary(&url).into_response()
}

// ────────────────────────────────────────────────────────────────────────────
// Callback — exchanges code for tokens, validates id_token, stores session
// ────────────────────────────────────────────────────────────────────────────

pub async fn handle_keycloak_callback(
    State(state): State<AppState>,
    session: Session,
    Query(params): Query<CallbackQuery>,
) -> Response {
    // ── CSRF check ──────────────────────────────────────────────────────────
    let stored_state: Option<String> = session.get(SESSION_STATE_KEY).await.unwrap_or(None);
    if stored_state.as_deref() != params.state.as_deref() {
        return (StatusCode::BAD_REQUEST, "State mismatch — possible CSRF").into_response();
    }
    // After the CSRF check, retrieve the PKCE verifier
    let code_verifier: String = match session.get(SESSION_PKCE_VERIFIER_KEY).await.unwrap_or(None) {
        Some(v) => v,
        None => return (StatusCode::BAD_REQUEST, "Missing PKCE verifier").into_response(),
    };
    session
        .remove::<String>(SESSION_PKCE_VERIFIER_KEY)
        .await
        .ok();

    let base = format!("{}/auth/callback", APP_BASE);

    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", &params.code),
        ("client_id", CLIENT_ID),
        ("redirect_uri", &base),
        ("code_verifier", &code_verifier), // ← this is the only addition
    ];

    let token_url = format!(
        "{}/realms/{}/protocol/openid-connect/token",
        KEYCLOAK_BASE, REALM
    );

    let resp = match state.http.post(&token_url).form(&form).send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("Token request failed: {}", e),
            )
                .into_response();
        }
    };

    let token: TokenResponse = match resp.json().await {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to parse token response: {}", e),
            )
                .into_response();
        }
    };

    // ── Validate id_token ────────────────────────────────────────────────────
    let id_token_str = match &token.id_token {
        Some(t) => t.clone(),
        None => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "No id_token in response").into_response();
        }
    };

    let claims = match validate_id_token(&state, &id_token_str).await {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                format!("Token validation failed: {}", e),
            )
                .into_response();
        }
    };

    // ── Store user in session ────────────────────────────────────────────────
    let user = SessionUser {
        sub: claims.sub.clone(),
        username: claims
            .preferred_username
            .unwrap_or_else(|| claims.sub.clone()),
        email: claims.email,
    };
    session.insert(SESSION_USER_KEY, &user).await.ok();

    Redirect::to("/dashboard").into_response()
}

// ────────────────────────────────────────────────────────────────────────────
// JWT validation using Keycloak JWKS
// ────────────────────────────────────────────────────────────────────────────

async fn validate_id_token(state: &AppState, id_token: &str) -> Result<IdTokenClaims, String> {
    let header = decode_header(id_token).map_err(|e| e.to_string())?;
    let kid = header.kid.ok_or("No kid in token header")?;

    let jwks = state.get_jwks().await?;
    let key = jwks
        .keys
        .iter()
        .find(|k| k.kid == kid)
        .ok_or_else(|| format!("No matching key for kid: {}", kid))?;

    // Build decoding key from the JWK (RSA via n+e or x5c)
    let decoding_key = if let (Some(n), Some(e)) = (&key.n, &key.e) {
        DecodingKey::from_rsa_components(n, e).map_err(|e| e.to_string())?
    } else if let Some(x5c) = &key.x5c {
        let cert_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            x5c.first().ok_or("Empty x5c")?
        );
        DecodingKey::from_rsa_pem(cert_pem.as_bytes()).map_err(|e| e.to_string())?
    } else {
        return Err("Cannot build decoding key from JWK".into());
    };

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[format!("{}/realms/{}", KEYCLOAK_BASE, REALM)]);
    validation.set_audience(&[CLIENT_ID]);

    let token_data =
        decode::<IdTokenClaims>(id_token, &decoding_key, &validation).map_err(|e| e.to_string())?;

    Ok(token_data.claims)
}

// ────────────────────────────────────────────────────────────────────────────
// Logout — clears session then redirects to Keycloak logout
// ────────────────────────────────────────────────────────────────────────────

pub async fn handle_logout(session: Session) -> Response {
    session.remove::<SessionUser>(SESSION_USER_KEY).await.ok();
    session.remove::<String>(SESSION_STATE_KEY).await.ok();

    let logout = format!("{APP_BASE}/");

    let logout_url = format!(
        "{}/realms/{}/protocol/openid-connect/logout\
         ?post_logout_redirect_uri={}\
         &client_id={}",
        KEYCLOAK_BASE, REALM, logout, CLIENT_ID
    );

    Redirect::to(&logout_url).into_response()
}
