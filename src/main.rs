use anyhow::Result;
use axum::{
    Router,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use maud::{DOCTYPE, html};
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
mod webauthn;

#[tokio::main]
async fn main() -> Result<()> {
    let router = Router::new()
        .route("/", get(handle_index))
        .route("/auth/login", get(handle_second_file))
        .route("/auth/reg", get(handle_third_file))
        .route("/auth/succ", get(Html("hello world")))
        .route("/auth/ssucc", get(Html("bye world")))

        .route("/webauthn/register/start", get(webauthn::register_start))
        .route("/webauthn/register/finish", post(webauthn::register_finish))

        .route("/webauthn/login/start", get(webauthn::login_start))
        .route("/webauthn/login/finish", post(webauthn::login_finish))

        .nest_service("/static", ServeDir::new("./static/"));

    let listener = TcpListener::bind("0.0.0.0:1234").await.unwrap();
    if let Err(e) = axum::serve(listener, router).await {
        panic!("{}", e.to_string());
    }

    Ok(())
}

async fn handle_index() -> Response {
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
            div class="bg-black w-full flex-1 flex justify-center items-center flex-col" {
                a href="/auth/login" class="text-gray-200 text-xl hover:text-gray-600" { "-------[*]-------" }
            }
        }
    )
    .into_response()
}

async fn handle_second_file() -> Response {
    html!(
        (DOCTYPE)
        head {
            link href="/static/styles.css" rel="stylesheet" { }
            script src="/static/passkey.js" { }
        }

        body class="bg-[#100b1d] flex justify-center items-center h-screen flex-col" {
            div class="w-full flex-[0.5] flex justify-end items-center flex-col" {
                p class="text-gray-100 text-[74px]" { "authorization" }
                div class="w-full h-6 border-b-2 border-dashed border-gray-100" {}
            }
            div class="w-full bg-black flex-1 flex justify-center items-center flex-col" {
                div class="grid grid-cols-[auto,1fr] gap-x-4 items-center w-80 text-lg font-[Mussels]" {
                    label for="login" class="text-gray-100 " { "login:" }
                    input id="login" type="text" name="login"
                        class="text-gray-100 border-b-1 bg-transparent outline-none w-full"
                    {}
                    label for="pswrd" class="text-gray-100 mt-4" { "password:" }
                    input id="pswrd" type="password" name="pswrd"
                        class="text-gray-100 border-b-1 bg-transparent outline-none w-full"
                    {}
                }
                div class="flex w-80 text-center text-lg font-[Mussels]" {
                    a href="/" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "come back" }
                    a href="/auth/login" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "login" }
                    a href="/auth/reg" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "register" }
                    a href="#" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" onclick="loginWithPasskey()" { "passkey" }
                }
            }
        }
    )
    .into_response()
}
async fn handle_third_file() -> Response {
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
            div class="w-full bg-black flex-1 flex justify-center items-center flex-col" {
                div class="grid grid-cols-[auto,1fr] gap-x-4 items-center w-80 text-lg font-[Mussels]" {

                    label for="email" class="text-gray-100 " { "email:" }
                    input id="email" type="text" name="email"
                        class="text-gray-100 border-b-1 bg-transparent outline-none w-full"
                    {}
                    label for="pswrd" class="text-gray-100 mt-4" { "password:" }
                    input id="pswrd" type="password" name="pswrd"
                        class="text-gray-100 border-b-1 bg-transparent outline-none w-full"
                    {}
                    label for="r-pswrd" class="text-gray-100 mt-4" { "repeat password:" }
                    input id="r-pswrd" type="password" name="r-pswrd"
                        class="text-gray-100 border-b-1 bg-transparent outline-none w-full"
                    {}

                }
                div class="flex w-80 text-center text-lg font-[Mussels]" {
                    a href="/" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "come back" }
                    a href="/auth/reg" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "register" }
                    a href="/auth/login" class="text-gray-100 mt-4 flex-1 hover:text-gray-600" { "login" }
                }
            }
        }
    )
    .into_response()
}

