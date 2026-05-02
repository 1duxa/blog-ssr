use anyhow::Result;
use axum::{
    Router,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use maud::{DOCTYPE, html};
use reqwest::Client;
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

use crate::auth::{
    Jwks, KEYCLOAK_BASE, REALM, SESSION_USER_KEY, SessionUser, handle_auth_start,
    handle_keycloak_callback, handle_logout,
};

mod auth;

pub const APP_BASE: &str = "http://localhost:1234";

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
                    a href="/auth/start" class="text-gray-200 text-xl hover:text-gray-600" { "-------[*]-------" }
                }
            }
        }
    )
    .into_response()
}

async fn handle_dashboard(session: Session) -> Response {
    let user: Option<SessionUser> = session.get(SESSION_USER_KEY).await.unwrap_or(None);

    match user {
        None => Redirect::to("/auth/start").into_response(),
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
