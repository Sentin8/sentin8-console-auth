// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-License-Identifier: Apache-2.0

//! The HTTP surface: sign-in, callback, and the authenticated proxy hop.
//!
//! The front proxies every console request so pgAdmin stays on loopback and
//! the browser can never reach it directly. An unauthenticated request never
//! reaches pgAdmin at all - it is redirected to `/login` first (DESIGN §2).

use crate::config::Config;
use crate::flow::{self, PendingFlow};
use crate::session::{self, Session};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get};
use axum::Router;
use serde::Deserialize;
use std::sync::Arc;

/// Names used for the two short-lived cookies.
const SESSION_COOKIE: &str = "s8_console_session";
const PENDING_COOKIE: &str = "s8_console_pending";

/// Shared state handed to every handler.
pub struct AppState {
    /// Runtime configuration.
    pub cfg: Config,
    /// The FAPI client (its discovery/JWKS caches live inside).
    pub client: sentin8::auth::fapi::Client,
    /// The HTTP client used for the pgAdmin hop.
    pub upstream: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        http_body_util::Full<bytes::Bytes>,
    >,
}

/// Bind and serve the front.
///
/// # Errors
///
/// Fails when the bind address cannot be acquired.
pub async fn serve(cfg: Config) -> anyhow::Result<()> {
    let client = flow::build_client(&cfg)?;
    let upstream = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build(hyper_util::client::legacy::connect::HttpConnector::new());

    let state = Arc::new(AppState {
        cfg,
        client,
        upstream,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/logout", get(logout))
        .fallback(any(proxy))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind(&state.cfg.listen_addr).await?;
    tracing::info!(addr = %state.cfg.listen_addr, "console-auth listening");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

/// Begin a sign-in attempt.
async fn login(State(st): State<Arc<AppState>>) -> Response {
    let (url, pending) = match flow::begin(&st.client, &st.cfg).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "console-auth: cannot start the flow");
            return (StatusCode::BAD_GATEWAY, format!("sign-in unavailable: {e}"))
                .into_response();
        }
    };
    let pending_val = encode_pending(&st.cfg, &pending);
    (
        StatusCode::FOUND,
        [
            ("location", url),
            (
                "set-cookie",
                format!(
                    "{PENDING_COOKIE}={pending_val}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600"
                ),
            ),
        ],
    )
        .into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Complete a sign-in attempt.
async fn callback(
    State(st): State<Arc<AppState>>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    if let Some(err) = q.error {
        let detail = q.error_description.unwrap_or_default();
        tracing::warn!(error = %err, detail = %detail, "console-auth: issuer returned an error");
        return (StatusCode::UNAUTHORIZED, format!("sign-in denied: {err} {detail}"))
            .into_response();
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return (StatusCode::BAD_REQUEST, "missing code or state".to_string()).into_response();
    };

    let Some(pending) = read_pending(&st.cfg, &headers) else {
        return (StatusCode::BAD_REQUEST, "no pending sign-in - restart at /login".to_string())
            .into_response();
    };

    let email = match flow::complete(&st.client, &st.cfg, &pending, &code, &state).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "console-auth: callback rejected");
            return (StatusCode::BAD_GATEWAY, format!("token exchange failed: {e}"))
                .into_response();
        }
    };

    let now = chrono::Utc::now().timestamp();
    let mut sess = Session {
        email: email.clone(),
        expires_at: now + st.cfg.session_ttl_secs,
        pgadmin_session: None,
    };
    // Open the pgAdmin session now: the webserver source authenticates only
    // through POST /authenticate/login, never from bare assertion headers.
    // The browser User-Agent must be forwarded: pgAdmin binds the session to
    // `sha256(peer + X-Forwarded-For + User-Agent)` (flask_paranoid), so a
    // handshake without it invalidates every proxied replay.
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    match open_pgadmin_session(&st, &email, user_agent.as_deref()).await {
        Ok(sid) => sess.pgadmin_session = Some(sid),
        Err(e) => {
            tracing::warn!(error = %e, "console-auth: pgAdmin handshake failed");
            return (StatusCode::BAD_GATEWAY, format!("console handshake failed: {e}"))
                .into_response();
        }
    }
    let value = session::encode(&st.cfg.cookie_key, &sess);
    tracing::info!(user = %email, "console-auth: signed in");
    (
        StatusCode::FOUND,
        [
            ("location", "/".to_string()),
            (
                "set-cookie",
                format!(
                    "{SESSION_COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
                    st.cfg.session_ttl_secs
                ),
            ),
        ],
    )
        .into_response()
}

async fn logout() -> Response {
    (
        StatusCode::FOUND,
        [
            ("location", "/".to_string()),
            ("set-cookie", format!("{SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0")),
        ],
    )
        .into_response()
}

/// Proxy every other request to pgAdmin, asserting the session identity.
async fn proxy(
    State(st): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Response {
    let now = chrono::Utc::now().timestamp();
    let Some(mut sess) = read_session(&st.cfg, &headers, now) else {
        return Redirect::to("/login").into_response();
    };

    let target = format!(
        "{}{}",
        st.cfg.upstream_url,
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")
    );

    let mut out = HeaderMap::new();
    for (k, v) in headers.iter() {
        // Never forward our own cookies, and never forward a client-supplied
        // identity header - the assertion below is the only one pgAdmin sees.
        // `x-forwarded-for` / `x-real-ip` are dropped too: flask_paranoid
        // hashes them into the session fingerprint, and the handshake has no
        // client address, so forwarding one would invalidate every replay.
        if k.as_str().eq_ignore_ascii_case("cookie")
            || k.as_str().eq_ignore_ascii_case("host")
            || k.as_str().eq_ignore_ascii_case("x-forwarded-for")
            || k.as_str().eq_ignore_ascii_case("x-real-ip")
            || k.as_str().eq_ignore_ascii_case(&st.cfg.identity_header)
            || k.as_str().eq_ignore_ascii_case(&st.cfg.shared_secret_header)
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    if let (Ok(name), Ok(val)) = (
        HeaderName::from_bytes(st.cfg.identity_header.as_bytes()),
        HeaderValue::from_str(&sess.email),
    ) {
        out.insert(name, val);
    }
    if let (Ok(name), Ok(val)) = (
        HeaderName::from_bytes(st.cfg.shared_secret_header.as_bytes()),
        HeaderValue::from_str(&st.cfg.shared_secret),
    ) {
        out.insert(name, val);
    }

    // First attempt uses the sealed pgAdmin session, if we have one.
    let mut resp = match send(&st, &method, &target, &out, &body, sess.pgadmin_session.as_deref())
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "console-auth: pgAdmin hop failed");
            return (StatusCode::BAD_GATEWAY, format!("console unavailable: {e}"))
                .into_response();
        }
    };

    // pgAdmin drops its session on restart or expiry: re-open once, re-seal
    // the cookie for the browser, and replay the request exactly once.
    if pgadmin_session_expired(&resp) {
        let user_agent = headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        match open_pgadmin_session(&st, &sess.email, user_agent.as_deref()).await {
            Ok(sid) => {
                sess.pgadmin_session = Some(sid);
                resp = match send(&st, &method, &target, &out, &body, sess.pgadmin_session.as_deref())
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::error!(error = %e, "console-auth: pgAdmin replay failed");
                        return (StatusCode::BAD_GATEWAY, format!("console unavailable: {e}"))
                            .into_response();
                    }
                };

            }
            Err(e) => {
                tracing::warn!(error = %e, "console-auth: pgAdmin re-handshake failed");
            }
        }
    }

    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = match http_body_util::BodyExt::collect(resp.into_body())
        .await
        .map(|c| c.to_bytes())
    {
        Ok(b) => b,
        Err(e) => {
            return (StatusCode::BAD_GATEWAY, format!("upstream body: {e}")).into_response();
        }
    };
    let mut r = Response::new(axum::body::Body::from(bytes));
    *r.status_mut() = status;
    // Forward every upstream header EXCEPT Set-Cookie: pgAdmin's `pga4_session`
    // must never reach the browser. Our own sealed cookie is refreshed instead.
    for (k, v) in hdrs.iter() {
        if k.as_str().eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        r.headers_mut().append(k.clone(), v.clone());
    }
    if sess.pgadmin_session.is_some() {
        let sealed = session::encode(&st.cfg.cookie_key, &sess);
        if let Ok(v) = HeaderValue::from_str(&format!(
            "{SESSION_COOKIE}={sealed}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
            st.cfg.session_ttl_secs
        )) {
            r.headers_mut().append("set-cookie", v);
        }
    }
    r
}

/// One proxied request against pgAdmin, with the assertion headers and (when
/// present) the sealed pgAdmin session cookie.
async fn send(
    st: &Arc<AppState>,
    method: &Method,
    target: &str,
    out: &HeaderMap,
    body: &axum::body::Bytes,
    pgadmin_session: Option<&str>,
) -> Result<hyper::Response<hyper::body::Incoming>, String> {
    let mut req = hyper::Request::builder().method(method).uri(target);
    {
        let h = req.headers_mut().expect("fresh builder");
        for (k, v) in out.iter() {
            h.insert(k, v.clone());
        }
        if let Some(sid) = pgadmin_session {
            if let Ok(v) = HeaderValue::from_str(&format!("pga4_session={sid}")) {
                h.insert(axum::http::header::COOKIE, v);
            }
        }
    }
    let req = req
        .body(http_body_util::Full::new(body.clone()))
        .map_err(|e| format!("bad request: {e}"))?;
    st.upstream.request(req).await.map_err(|e| e.to_string())
}

/// Open a pgAdmin session through its webserver auth source. The source only
/// authenticates via `POST /authenticate/login`; the bare assertion headers
/// on any other request leave it anonymous. Returns the `pga4_session` value.
///
/// `user_agent` must carry the browser's own User-Agent: pgAdmin's
/// `ENHANCED_COOKIE_PROTECTION` (flask_paranoid) hashes the peer address, any
/// `X-Forwarded-For`, and the User-Agent into a session token, and invalidates
/// the session whenever a later request hashes differently.
async fn open_pgadmin_session(
    st: &Arc<AppState>,
    email: &str,
    user_agent: Option<&str>,
) -> Result<String, String> {
    let target = format!("{}/authenticate/login", st.cfg.upstream_url);
    let body = percent_encoding::utf8_percent_encode(
        email,
        percent_encoding::NON_ALPHANUMERIC,
    );
    let form = format!("email={body}");
    let mut req = hyper::Request::builder()
        .method(Method::POST)
        .uri(&target)
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(ua) = user_agent {
        if let Ok(v) = HeaderValue::from_str(ua) {
            req = req.header(axum::http::header::USER_AGENT, v);
        }
    }
    {
        let h = req.headers_mut().expect("fresh builder");
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(st.cfg.identity_header.as_bytes()),
            HeaderValue::from_str(email),
        ) {
            h.insert(n, v);
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(st.cfg.shared_secret_header.as_bytes()),
            HeaderValue::from_str(&st.cfg.shared_secret),
        ) {
            h.insert(n, v);
        }
    }
    let req = req
        .body(http_body_util::Full::new(bytes::Bytes::from(form)))
        .map_err(|e| format!("handshake request: {e}"))?;
    let resp = st
        .upstream
        .request(req)
        .await
        .map_err(|e| format!("handshake hop: {e}"))?;
    // pgAdmin answers 200 even when it refuses the assertion, so the
    // `pga4_session` cookie is the only reliable success signal.
    for v in resp.headers().get_all("set-cookie").iter() {
        if let Ok(s) = v.to_str() {
            for part in s.split(';') {
                if let Some(rest) = part.trim().strip_prefix("pga4_session=") {
                    if !rest.is_empty() {
                        return Ok(rest.to_string());
                    }
                }
            }
        }
    }
    Err("pgAdmin did not issue a pga4_session - handshake rejected".to_string())
}

/// True when pgAdmin is answering as an anonymous client: a 401/403 or a
/// redirect to its login page.
fn pgadmin_session_expired<B>(resp: &hyper::Response<B>) -> bool {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return true;
    }
    if status.is_redirection() {
        if let Some(loc) = resp.headers().get("location") {
            if let Ok(s) = loc.to_str() {
                return s.contains("/login");
            }
        }
    }
    false
}

fn encode_pending(cfg: &Config, p: &PendingFlow) -> String {
    // The pending cookie is signed with the same key: a forged verifier
    // would let a client fix the PKCE challenge, which defeats PKCE.
    session::encode_pending(&cfg.cookie_key, &p.pkce_verifier, &p.state)
}

fn read_pending(cfg: &Config, headers: &HeaderMap) -> Option<PendingFlow> {
    let raw = cookie_value(headers, PENDING_COOKIE)?;
    let (pkce_verifier, state) = session::decode_pending(&cfg.cookie_key, &raw)?;
    Some(PendingFlow { pkce_verifier, state })
}

fn read_session(cfg: &Config, headers: &HeaderMap, now: i64) -> Option<Session> {
    let raw = cookie_value(headers, SESSION_COOKIE)?;
    session::decode(&cfg.cookie_key, &raw, now)
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}
