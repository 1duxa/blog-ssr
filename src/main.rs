use anyhow::Result;
use axum::{
    Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use maud::{DOCTYPE, html};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

// ────────────────────────────────────────────────────────────────────────────
// Config - edit these to match your Keycloak setup
// ────────────────────────────────────────────────────────────────────────────

const KEYCLOAK_BASE: &str = "http://localhost:8080";
const REALM: &str = "master"; // change to your realm name
const CLIENT_ID: &str = "blog";
const APP_BASE: &str = "http://localhost:1234";

// ────────────────────────────────────────────────────────────────────────────
// App state shared across handlers
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct AppState {
    http: Client,
    jwks: Arc<tokio::sync::RwLock<Option<Jwks>>>,
}

impl AppState {
    fn new() -> Self {
        Self {
            http: Client::new(),
            jwks: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    // Returns the JWKS, fetching from Keycloak if not yet cached.
    async fn get_jwks(&self) -> Result<Jwks, String> {
        {
            let lock = self.jwks.read().await;
            if let Some(jwks) = lock.clone() {
                return Ok(jwks);
            }
        }

        let url = format!(
            "{}/realms/{}/protocol/openid-connect/certs",
            KEYCLOAK_BASE, REALM
        );
        let jwks: Jwks = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;

        *self.jwks.write().await = Some(jwks.clone());
        Ok(jwks)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// JWKS / JWT types
// ────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct Jwks {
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

const SESSION_USER_KEY: &str = "user";
const SESSION_STATE_KEY: &str = "oauth_state";

#[derive(Debug, Serialize, Deserialize, Clone)]
struct SessionUser {
    sub: String,
    username: String,
    email: Option<String>,
}

// ────────────────────────────────────────────────────────────────────────────
// Query params
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: String,
    state: Option<String>,
    session_state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StartQuery {
    hint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: u64,
}

// ────────────────────────────────────────────────────────────────────────────
// Main
// ────────────────────────────────────────────────────────────────────────────
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let session_store = MemoryStore::default();
    let session_layer = SessionManagerLayer::new(session_store).with_secure(false); // set true in production with HTTPS

    let state = AppState::new();

    let router = Router::new()
        .route("/", get(handle_index))
        .route("/auth/login", get(handle_login_page))
        .route("/auth/reg", get(handle_register_page))
        .route("/auth/start", get(handle_auth_start))
        .route("/auth/callback", get(handle_keycloak_callback))
        .route("/auth/logout", get(handle_logout))
        .route("/dashboard", get(handle_dashboard))
        .nest_service("/static", ServeDir::new("./static/"))
        .layer(session_layer)
        .with_state(state);

    let listener = TcpListener::bind("0.0.0.0:1234").await?;
    tracing::info!("Listening on http://localhost:1234");
    axum::serve(listener, router).await?;

    Ok(())
}

// ────────────────────────────────────────────────────────────────────────────
// Auth start - redirects to Keycloak
// ────────────────────────────────────────────────────────────────────────────

async fn handle_auth_start(session: Session, Query(params): Query<StartQuery>) -> Response {
    // Generate a random state value to prevent CSRF
    let state_value = format!("{:x}", rand::random::<u64>());
    session.insert(SESSION_STATE_KEY, &state_value).await.ok();

    let mut url = format!(
        "{}/realms/{}/protocol/openid-connect/auth\
         ?client_id={}\
         &redirect_uri={}/auth/callback\
         &response_type=code\
         &scope=openid profile email\
         &state={}",
        KEYCLOAK_BASE, REALM, CLIENT_ID, APP_BASE, state_value
    );

    if params.hint.as_deref() == Some("passkey") {
        url.push_str("&acr_values=passkey");
        //url.push_str("&kc_action=passkey-auth");
    }

    Redirect::temporary(&url).into_response()
}

// ────────────────────────────────────────────────────────────────────────────
// Callback — exchanges code for tokens, validates id_token, stores session
// ────────────────────────────────────────────────────────────────────────────

async fn handle_keycloak_callback(
    State(state): State<AppState>,
    session: Session,
    Query(params): Query<CallbackQuery>,
) -> Response {
    // ── CSRF check ──────────────────────────────────────────────────────────
    let stored_state: Option<String> = session.get(SESSION_STATE_KEY).await.unwrap_or(None);
    if stored_state.as_deref() != params.state.as_deref() {
        return (StatusCode::BAD_REQUEST, "State mismatch — possible CSRF").into_response();
    }
    session.remove::<String>(SESSION_STATE_KEY).await.ok();
    let base = format!("{}/auth/callback", APP_BASE);

    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", &params.code),
        ("client_id", CLIENT_ID),
        ("redirect_uri", &base),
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

async fn handle_logout(session: Session) -> Response {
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

// ────────────────────────────────────────────────────────────────────────────
// Pages
// ────────────────────────────────────────────────────────────────────────────

async fn handle_index(session: Session) -> Response {
    let user: Option<SessionUser> = session.get(SESSION_USER_KEY).await.unwrap_or(None);

    html!(
        (DOCTYPE)
        head {
            script src="https://unpkg.com/htmx.org" { }
            link href="/static/styles.css" rel="stylesheet" { }
        }
        body class="bg-[#100b1d] flex justify-center items-center h-screen flex-col" {
            div class="w-full flex-[0.5] flex justify-end items-center flex-col" {
                p class="text-gray-100 text-[74px]" { "welcome to my blog!" }
                div class="w-full h-6 border-b-2 border-dashed border-gray-100" {}
            }
            div class="bg-black w-full flex-1 flex justify-center items-center flex-col gap-4" {
                @if let Some(u) = user {
                    p class="text-gray-300 text-xl" { "hey, " (u.username) "!" }
                    a href="/dashboard" class="text-gray-200 text-xl hover:text-gray-600" { "-------[dashboard]-------" }
                    a href="/auth/logout" class="text-gray-500 text-sm hover:text-gray-400" { "logout" }
                } @else {
                    a href="/auth/login" class="text-gray-200 text-xl hover:text-gray-600" { "-------[*]-------" }
                }
            }
        }
    )
    .into_response()
}

async fn handle_login_page() -> Response {
    html!(
        (DOCTYPE)
        head {
            link href="/static/styles.css" rel="stylesheet" { }
        }
        body class="bg-[#100b1d] flex justify-center items-center h-screen flex-col" {
            div class="w-full flex-[0.5] flex justify-end items-center flex-col" {
                p class="text-gray-100 text-[74px]" { "authorization" }
                div class="w-full h-6 border-b-2 border-dashed border-gray-100" {}
            }
            div class="w-full bg-black flex-1 flex justify-center items-center flex-col gap-6" {
                p class="text-gray-400 text-sm max-w-xs text-center" {
                    "Login is handled securely via Keycloak. Click an option below to continue."
                }
                div class="flex w-80 text-center text-lg font-[Mussels] flex-col gap-3" {
                    a href="/auth/start"
                        class="text-gray-100 border border-gray-700 py-2 hover:border-gray-400 hover:text-white transition-colors" {
                        "login / register"
                    }
                    a href="/auth/start?hint=passkey"
                        class="text-gray-100 border border-gray-700 py-2 hover:border-gray-400 hover:text-white transition-colors" {
                        "login with passkey"
                    }
                    a href="/" class="text-gray-500 text-sm hover:text-gray-400 mt-2" { "come back" }
                }
            }
        }
    )
    .into_response()
}

// Registration is handled by Keycloak — this page just explains that
// and links to Keycloak's registration page directly.
async fn handle_register_page() -> Response {
    let register_url = format!(
        "{}/realms/{}/protocol/openid-connect/registrations\
         ?client_id={}\
         &redirect_uri={}/auth/callback\
         &response_type=code\
         &scope=openid profile email",
        KEYCLOAK_BASE, REALM, CLIENT_ID, APP_BASE
    );

    html!(
        (DOCTYPE)
        head {
            link href="/static/styles.css" rel="stylesheet" { }
        }
        body class="bg-[#100b1d] flex justify-center items-center h-screen flex-col" {
            div class="w-full flex-[0.5] flex justify-end items-center flex-col" {
                p class="text-gray-100 text-[74px]" { "registration" }
                div class="w-full h-6 border-b-2 border-dashed border-gray-100" {}
            }
            div class="w-full bg-black flex-1 flex justify-center items-center flex-col gap-6" {
                p class="text-gray-400 text-sm max-w-xs text-center" {
                    "Registration is handled via Keycloak. You can also add a passkey after registering from your account settings."
                }
                div class="flex w-80 text-center text-lg font-[Mussels] flex-col gap-3" {
                    a href=(register_url)
                        class="text-gray-100 border border-gray-700 py-2 hover:border-gray-400 hover:text-white transition-colors" {
                        "create account"
                    }
                    a href="/auth/login" class="text-gray-500 text-sm hover:text-gray-400" { "already have an account?" }
                    a href="/" class="text-gray-500 text-sm hover:text-gray-400" { "come back" }
                }
            }
        }
    )
    .into_response()
}

async fn handle_dashboard(session: Session) -> Response {
    let user: Option<SessionUser> = session.get(SESSION_USER_KEY).await.unwrap_or(None);

    match user {
        None => Redirect::to("/auth/login").into_response(),
        Some(u) => html!(
            (DOCTYPE)
            head {
                link href="/static/styles.css" rel="stylesheet" { }
            }
            body class="bg-[#100b1d] flex justify-center items-center h-screen flex-col" {
                div class="w-full flex-[0.5] flex justify-end items-center flex-col" {
                    p class="text-gray-100 text-[74px]" { "dashboard" }
                    div class="w-full h-6 border-b-2 border-dashed border-gray-100" {}
                }
                div class="w-full bg-black flex-1 flex justify-center items-center flex-col gap-4" {
                    p class="text-gray-100 text-2xl" { "welcome back, " (u.username) }
                    @if let Some(email) = &u.email {
                        p class="text-gray-500 text-sm" { (email) }
                    }
                    p class="text-gray-700 text-xs font-mono" { "sub: " (u.sub) }
                    a href="/auth/logout" class="text-gray-500 text-sm hover:text-gray-300 mt-8" { "logout" }
                }
            }
        )
        .into_response(),
    }
}
