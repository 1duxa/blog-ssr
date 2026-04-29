use axum::Json;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use webauthn_rs::prelude::*;

fn create_webauthn() -> Webauthn {
    WebauthnBuilder::new("localhost", &Url::parse("http://localhost:1234").unwrap())
        .expect("invalid config")
        .build()
        .unwrap()
}
use uuid::Uuid;

pub struct User {
    id: Uuid,
    username: String,
    credentials: Vec<Passkey>,
}
use std::collections::HashMap;
use std::sync::Mutex;

use std::sync::LazyLock;
pub static REG_STATE: LazyLock<Mutex<Option<PasskeyRegistration>>> =
    LazyLock::new(|| Mutex::new(None));
pub static USERS: LazyLock<Mutex<HashMap<String, User>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
pub static AUTH_STATE: LazyLock<Mutex<Option<PasskeyAuthentication>>> =
    LazyLock::new(|| Mutex::new(None));

pub async fn register_start() -> impl IntoResponse {
    let webauthn = create_webauthn();

    let user = User {
        id: Uuid::new_v4(),
        username: "test".to_string(),
        credentials: vec![],
    };

    let (ccr, reg_state) = webauthn
        .start_passkey_registration(user.id, &user.username, &user.username, None)
        .unwrap();

    *REG_STATE.lock().unwrap() = Some(reg_state);
    USERS.lock().unwrap().insert(user.username.clone(), user);
    Json(ccr)
}
pub async fn register_finish(Json(data): Json<RegisterPublicKeyCredential>) -> impl IntoResponse {
    let webauthn = create_webauthn();

    let reg_state = REG_STATE.lock().unwrap().take().unwrap();

    let result = webauthn
        .finish_passkey_registration(&data, &reg_state)
        .unwrap();
    let mut users = USERS.lock().unwrap();

    let user = users.get_mut("test").unwrap();

    user.credentials.push(result);
    "ok"
}
pub async fn login_start() -> impl IntoResponse {
    let webauthn = create_webauthn();
    let mut a = USERS.lock().unwrap_or_else(|e| e.into_inner());
    let user = a.entry("test".to_string()).or_insert(User {
        id: Uuid::new_v4(),
        username: "test".to_string(),
        credentials: vec![],
    });
    let user = match a.get("test") {
        Some(u) => u,
        None => {
            return (StatusCode::from_u16(502).unwrap(), Json("user not found")).into_response();
        }
    };

    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&user.credentials)
        .unwrap();
    *AUTH_STATE.lock().unwrap() = Some(auth_state);
    (Json(rcr)).into_response()
}
pub async fn login_finish(Json(data): Json<PublicKeyCredential>) -> impl IntoResponse {
    let webauthn = create_webauthn();

    let auth_state = AUTH_STATE.lock().unwrap().take().unwrap();

    let result = webauthn
        .finish_passkey_authentication(&data, &auth_state)
        .unwrap();

    if result.user_verified() {
        "logged in"
    } else {
        "failed"
    }
}
