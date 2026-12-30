use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::Json;
use axum::Router;
use axum::extract::{Path as UrlPath, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use chrono::{DateTime, TimeDelta, Utc};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager, Runtime};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, watch};
use tracing::{info, warn};
use wf_core::{CoreError, Result, WebUser};

use crate::settings::WebAccessSettings;
use crate::state::{AppState, lock, read};

pub const CONFIG_FILE: &str = "web_access.json";
const SESSION_COOKIE: &str = "merframe_session";
const SESSION_VALIDITY: TimeDelta = TimeDelta::days(30);
const JWKS_CACHE: Duration = Duration::from_hours(24);

/// Grants access to the read-only views. The future REST API will hang off this.
pub const READ: &str = "read";
/// Grants managing web users and their roles.
pub const USERS_MANAGE: &str = "users.manage";

/// Every permission understood by the web access server.
pub const PERMISSIONS: [&str; 2] = [READ, USERS_MANAGE];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Wanted {
    port: u16,
    cloudflare_team: Option<String>,
    cloudflare_aud: Option<String>,
}

/// A narrow view of the app state for the web server: local user and session
/// storage only. Implemented by [`AppState`] and by test fixtures.
pub trait WebUsers: Send + Sync {
    fn user(&self, username: &str) -> Result<Option<WebUser>>;
    fn users(&self) -> Result<Vec<WebUser>>;
    fn insert_user(&self, username: &str, password_hash: &str, role: &str) -> Result<bool>;
    fn update_user(
        &self,
        username: &str,
        password_hash: Option<&str>,
        role: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<bool>;
    fn delete_user(&self, username: &str) -> Result<bool>;
    fn insert_session(
        &self,
        token_hash: &str,
        username: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()>;
    fn session(&self, token_hash: &str) -> Result<Option<SessionUser>>;
    fn delete_session(&self, token_hash: &str) -> Result<bool>;
    fn delete_expired_sessions(&self, now: DateTime<Utc>) -> Result<usize>;
}

/// The user a session resolves to, flattened for the store join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUser {
    pub token_hash: String,
    pub username: String,
    pub expires_at: i64,
    pub role: String,
    pub enabled: bool,
}

impl WebUsers for AppState {
    fn user(&self, username: &str) -> Result<Option<WebUser>> {
        lock(&self.core).store().web_user(username)
    }

    fn users(&self) -> Result<Vec<WebUser>> {
        lock(&self.core).store().web_users()
    }

    fn insert_user(&self, username: &str, password_hash: &str, role: &str) -> Result<bool> {
        lock(&self.core)
            .store()
            .insert_web_user(username, password_hash, role, Utc::now())
    }

    fn update_user(
        &self,
        username: &str,
        password_hash: Option<&str>,
        role: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<bool> {
        lock(&self.core)
            .store()
            .update_web_user(username, password_hash, role, enabled, Utc::now())
    }

    fn delete_user(&self, username: &str) -> Result<bool> {
        lock(&self.core).store().delete_web_user(username)
    }

    fn insert_session(
        &self,
        token_hash: &str,
        username: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        lock(&self.core)
            .store()
            .insert_web_session(token_hash, username, expires_at)
    }

    fn session(&self, token_hash: &str) -> Result<Option<SessionUser>> {
        lock(&self.core)
            .store()
            .web_session(token_hash)
            .map(|found| {
                found.map(|session| SessionUser {
                    token_hash: session.token_hash,
                    username: session.username,
                    expires_at: session.expires_at,
                    role: session.role,
                    enabled: session.enabled,
                })
            })
    }

    fn delete_session(&self, token_hash: &str) -> Result<bool> {
        lock(&self.core).store().delete_web_session(token_hash)
    }

    fn delete_expired_sessions(&self, now: DateTime<Utc>) -> Result<usize> {
        lock(&self.core).store().delete_expired_web_sessions(now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleConfig {
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareUserConfig {
    pub role: String,
}

/// The contents of the optional `web_access.json` in the app data directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub roles: std::collections::BTreeMap<String, RoleConfig>,
    pub cloudflare_users: std::collections::BTreeMap<String, CloudflareUserConfig>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            roles: std::collections::BTreeMap::from([
                (
                    "admin".to_owned(),
                    RoleConfig {
                        permissions: vec!["*".to_owned()],
                    },
                ),
                (
                    "viewer".to_owned(),
                    RoleConfig {
                        permissions: vec![READ.to_owned()],
                    },
                ),
            ]),
            cloudflare_users: std::collections::BTreeMap::new(),
        }
    }
}

/// The resolved identity of an authenticated request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    username: String,
    source: &'static str,
    permissions: Vec<String>,
}

impl Identity {
    fn granted(&self, permission: &str) -> bool {
        grants(&self.permissions, permission)
    }
}

fn grants(permissions: &[String], needed: &str) -> bool {
    permissions.iter().any(|granted| {
        granted == "*" || granted == needed || needed.starts_with(&format!("{granted}."))
    })
}

#[derive(Clone, Default)]
pub struct WebAccess {
    wanted: Arc<watch::Sender<Option<Wanted>>>,
    config: Arc<RwLock<WebConfig>>,
}

impl WebAccess {
    pub async fn configure(&self, settings: &WebAccessSettings, config_path: &Path) {
        let config = load_config(config_path);
        *self.config.write().await = config;
        let wanted = settings.enabled().then(|| Wanted {
            port: settings.web_access_port,
            cloudflare_team: settings.cloudflare_team.clone(),
            cloudflare_aud: settings.cloudflare_aud.clone(),
        });
        self.wanted
            .send_if_modified(|current| std::mem::replace(current, wanted.clone()) != wanted);
    }
}

fn load_config(path: &Path) -> WebConfig {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|error| {
            warn!(%error, path = path.display().to_string(), "Web access config is not valid JSON, using defaults");
            WebConfig::default()
        }),
        Err(_) => WebConfig::default(),
    }
}

#[derive(Clone)]
struct WebState {
    users: Arc<dyn WebUsers>,
    config: Arc<RwLock<WebConfig>>,
    cloudflare: Option<Cloudflare>,
    http: reqwest::Client,
    jwks: Arc<Mutex<Option<(JwkSet, Instant)>>>,
}

#[derive(Clone)]
struct Cloudflare {
    team: String,
    aud: Option<String>,
}

pub async fn serve<R: Runtime>(app: AppHandle<R>, state: Arc<AppState>) -> ! {
    let access = app.state::<WebAccess>();
    let initial = read(&state.settings).web_access.clone();
    access
        .configure(&initial, &state.data_dir.join(CONFIG_FILE))
        .await;
    let config = Arc::clone(&access.config);
    let mut wanted = access.wanted.subscribe();

    loop {
        let Some(settings) = wanted.borrow_and_update().clone() else {
            let _ = wanted.changed().await;
            continue;
        };

        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, settings.port)).await {
            Ok(listener) => listener,
            Err(error) => {
                warn!(port = settings.port, cause = %error, "Web access cannot listen");
                let _ = wanted.changed().await;
                continue;
            }
        };

        info!(port = settings.port, "Web access listening");
        let router = router(WebState {
            users: Arc::clone(&state) as Arc<dyn WebUsers>,
            config: Arc::clone(&config),
            cloudflare: settings.cloudflare_team.map(|team| Cloudflare {
                team,
                aud: settings.cloudflare_aud,
            }),
            http: state.http.clone(),
            jwks: Arc::new(Mutex::new(None)),
        });
        let mut stop = wanted.clone();
        let served = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = stop.changed().await;
            })
            .await;
        if let Err(error) = served {
            warn!(%error, "Web access stopped with an error");
        }

        info!(port = settings.port, "Web access stopped");
    }
}

fn router(state: WebState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/roles", get(roles))
        .route("/auth/users", get(list_users).post(create_user))
        .route(
            "/auth/users/{username}",
            patch(update_user).delete(remove_user),
        )
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({"status": "ok"}))
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    username: String,
    role: String,
    permissions: Vec<String>,
}

async fn login(State(web): State<WebState>, Json(request): Json<LoginRequest>) -> Response {
    let user = match web.users.user(&request.username) {
        Ok(Some(user)) => user,
        Ok(None) => return denied(),
        Err(error) => return server_error(&error),
    };
    let (username, role) = (user.username.clone(), user.role.clone());
    let password = request.password;
    let hash = user.password_hash;
    let verified = std::thread::spawn(move || verify_password(&password, &hash))
        .join()
        .unwrap_or(false);
    if !verified || !user.enabled {
        return denied();
    }
    if let Err(error) = web.users.delete_expired_sessions(Utc::now()) {
        warn!(%error, "Expired web sessions not removed");
    }

    let token = new_token();
    let expires_at = Utc::now() + SESSION_VALIDITY;
    if let Err(error) = web
        .users
        .insert_session(&token_hash(&token), &username, expires_at)
    {
        return server_error(&error);
    }

    session_response(
        LoginResponse {
            username,
            role: role.clone(),
            permissions: permissions_for(&web, &role).await,
        },
        &token,
    )
}

async fn logout(State(web): State<WebState>, headers: HeaderMap) -> Response {
    if let Some(token) = bearer_or_cookie(&headers) {
        match web.users.delete_session(&token_hash(&token)) {
            Ok(_) | Err(_) => {}
        }
    }
    cleared_session().into_response()
}

async fn me(State(web): State<WebState>, headers: HeaderMap) -> Response {
    let Some(identity) = resolve(&web, &headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    Json(MeResponse {
        username: identity.username,
        source: identity.source,
        permissions: identity.permissions,
    })
    .into_response()
}

#[derive(Serialize)]
struct MeResponse {
    username: String,
    source: &'static str,
    permissions: Vec<String>,
}

async fn roles(State(web): State<WebState>, headers: HeaderMap) -> Response {
    let Some(identity) = resolve(&web, &headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !identity.granted(USERS_MANAGE) && !identity.granted(READ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(&*web.config.read().await).into_response()
}

async fn list_users(State(web): State<WebState>, headers: HeaderMap) -> Response {
    if let Err(status) = require(&web, &headers, USERS_MANAGE).await {
        return status.into_response();
    }
    match web.users.users() {
        Ok(users) => Json(
            users
                .into_iter()
                .map(|user| PublicUser {
                    username: user.username,
                    role: user.role,
                    enabled: user.enabled,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => server_error(&error),
    }
}

#[derive(Serialize, Deserialize)]
struct PublicUser {
    username: String,
    role: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    role: String,
}

async fn create_user(
    State(web): State<WebState>,
    headers: HeaderMap,
    Json(request): Json<CreateUserRequest>,
) -> Response {
    if let Err(status) = require(&web, &headers, USERS_MANAGE).await {
        return status.into_response();
    }
    if !web.config.read().await.roles.contains_key(&request.role) {
        return Json(json!({"message": format!("Unknown role: {}", request.role)})).into_response();
    }
    let username = request.username;
    let password = request.password;
    let role = request.role;
    let created = std::thread::spawn(move || -> wf_core::Result<bool> {
        let hash = hash_password(&password)?;
        web.users.insert_user(&username, &hash, &role)
    })
    .join();
    match created {
        Ok(Ok(true)) => StatusCode::CREATED.into_response(),
        Ok(Ok(false)) => Json(json!({"message": "User already exists"})).into_response(),
        Ok(Err(error)) => server_error(&error),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    password: Option<String>,
    role: Option<String>,
    enabled: Option<bool>,
}

async fn update_user(
    State(web): State<WebState>,
    headers: HeaderMap,
    UrlPath(username): UrlPath<String>,
    Json(request): Json<UpdateUserRequest>,
) -> Response {
    if let Err(status) = require(&web, &headers, USERS_MANAGE).await {
        return status.into_response();
    }
    if let Some(role) = &request.role
        && !web.config.read().await.roles.contains_key(role)
    {
        return Json(json!({"message": format!("Unknown role: {role}")})).into_response();
    }
    let password = request.password;
    let mut hash = None;
    if let Some(password) = password {
        match std::thread::spawn(move || hash_password(&password)).join() {
            Ok(Ok(hashed)) => hash = Some(hashed),
            Ok(Err(error)) => return server_error(&error),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    match web.users.update_user(
        &username,
        hash.as_deref(),
        request.role.as_deref(),
        request.enabled,
    ) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => server_error(&error),
    }
}

async fn remove_user(
    State(web): State<WebState>,
    headers: HeaderMap,
    UrlPath(username): UrlPath<String>,
) -> Response {
    if let Err(status) = require(&web, &headers, USERS_MANAGE).await {
        return status.into_response();
    }
    match web.users.delete_user(&username) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => server_error(&error),
    }
}

async fn require(
    web: &WebState,
    headers: &HeaderMap,
    permission: &str,
) -> std::result::Result<Identity, StatusCode> {
    let identity = resolve(web, headers)
        .await
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if identity.granted(permission) {
        Ok(identity)
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// Resolves the requesting identity from a session token or, when Cloudflare
/// Access is configured, from the validated `Cf-Access-Jwt-Assertion`.
async fn resolve(web: &WebState, headers: &HeaderMap) -> Option<Identity> {
    if let Some(cloudflare) = &web.cloudflare
        && let Some(identity) = cloudflare_identity(web, cloudflare, headers).await
    {
        return Some(identity);
    }
    session_identity(web, headers).await
}

async fn session_identity(web: &WebState, headers: &HeaderMap) -> Option<Identity> {
    let token = bearer_or_cookie(headers)?;
    let session = web.users.session(&token_hash(&token)).ok()??;
    if !session.enabled {
        return None;
    }
    let permissions = permissions_for(web, &session.role).await;
    Some(Identity {
        username: session.username,
        source: "local",
        permissions,
    })
}

#[derive(Deserialize)]
struct AccessClaims {
    sub: String,
    email: Option<String>,
}

async fn cloudflare_identity(
    web: &WebState,
    cloudflare: &Cloudflare,
    headers: &HeaderMap,
) -> Option<Identity> {
    let assertion = headers
        .get("cf-access-jwt-assertion")?
        .to_str()
        .ok()?
        .to_owned();
    let email = validate_access_token(web, cloudflare, &assertion).await?;
    let role = web
        .config
        .read()
        .await
        .cloudflare_users
        .get(&email)?
        .role
        .clone();
    let permissions = permissions_for(web, &role).await;
    Some(Identity {
        username: email,
        source: "cloudflare",
        permissions,
    })
}

async fn validate_access_token(
    web: &WebState,
    cloudflare: &Cloudflare,
    token: &str,
) -> Option<String> {
    let kid = jsonwebtoken::decode_header(token).ok()?.kid?;
    let jwk = access_jwks(web, cloudflare, &kid).await?;
    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_issuer(&[format!("https://{}.cloudflareaccess.com", cloudflare.team)]);
    if let Some(aud) = &cloudflare.aud {
        validation.set_audience(&[aud]);
    }
    let claims = decode::<AccessClaims>(token, &DecodingKey::from_jwk(&jwk).ok()?, &validation)
        .ok()?
        .claims;
    claims.email.or(Some(claims.sub))
}

async fn access_jwks(
    web: &WebState,
    cloudflare: &Cloudflare,
    kid: &str,
) -> Option<jsonwebtoken::jwk::Jwk> {
    let cached = web.jwks.lock().await.clone();
    let jwks = match cached {
        Some((set, at)) if at.elapsed() < JWKS_CACHE => set,
        _ => {
            let url = format!(
                "https://{}.cloudflareaccess.com/cdn-cgi/access/certs",
                cloudflare.team
            );
            match web.http.get(url).send().await {
                Ok(response) if response.status().is_success() => {
                    match response.json::<JwkSet>().await {
                        Ok(set) => {
                            *web.jwks.lock().await = Some((set.clone(), Instant::now()));
                            set
                        }
                        Err(error) => {
                            warn!(%error, "Parsing the Cloudflare Access certs failed");
                            return None;
                        }
                    }
                }
                Ok(response) => {
                    warn!(status = %response.status(), "Fetching the Cloudflare Access certs failed");
                    return None;
                }
                Err(error) => {
                    warn!(%error, "Fetching the Cloudflare Access certs failed");
                    return None;
                }
            }
        }
    };
    jwks.find(kid).cloned()
}

fn bearer_or_cookie(headers: &HeaderMap) -> Option<String> {
    if let Some(token) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|bearer| bearer.strip_prefix("Bearer "))
    {
        return Some(token.to_owned());
    }
    for header in headers.get_all(COOKIE) {
        let Ok(header) = header.to_str() else {
            continue;
        };
        for part in header.split(';') {
            if let Some(token) = part.trim().strip_prefix(SESSION_COOKIE) {
                return token.strip_prefix('=').map(str::to_owned);
            }
        }
    }
    None
}

fn session_response(payload: impl Serialize, token: &str) -> Response {
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={}",
        SESSION_VALIDITY.num_seconds()
    );
    let mut response = Json(payload).into_response();
    if let Ok(value) = cookie.parse() {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

fn cleared_session() -> impl IntoResponse {
    let mut response = Json(json!({"logged_out": true})).into_response();
    if let Ok(value) =
        format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0").parse()
    {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

fn denied() -> Response {
    StatusCode::UNAUTHORIZED.into_response()
}

fn server_error(error: &CoreError) -> Response {
    warn!(%error, "Web access store error");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

fn permissions_for(web: &WebState, role: &str) -> impl Future<Output = Vec<String>> {
    let config = Arc::clone(&web.config);
    let role = role.to_owned();
    async move {
        config
            .read()
            .await
            .roles
            .get(&role)
            .map_or_default(|config| config.permissions.clone())
    }
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex(&bytes)
}

fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt =
        SaltString::encode_b64(&salt).map_err(|error| CoreError::WebPassword(error.to_string()))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| CoreError::WebPassword(error.to_string()))
}

fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::state::lock;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;
    use wf_core::Store;

    struct StoreUsers(std::sync::Mutex<Store>);

    impl WebUsers for StoreUsers {
        fn user(&self, username: &str) -> Result<Option<WebUser>> {
            lock(&self.0).web_user(username)
        }

        fn users(&self) -> Result<Vec<WebUser>> {
            lock(&self.0).web_users()
        }

        fn insert_user(&self, username: &str, password_hash: &str, role: &str) -> Result<bool> {
            lock(&self.0).insert_web_user(username, password_hash, role, Utc::now())
        }

        fn update_user(
            &self,
            username: &str,
            password_hash: Option<&str>,
            role: Option<&str>,
            enabled: Option<bool>,
        ) -> Result<bool> {
            lock(&self.0).update_web_user(username, password_hash, role, enabled, Utc::now())
        }

        fn delete_user(&self, username: &str) -> Result<bool> {
            lock(&self.0).delete_web_user(username)
        }

        fn insert_session(
            &self,
            token_hash: &str,
            username: &str,
            expires_at: DateTime<Utc>,
        ) -> Result<()> {
            lock(&self.0).insert_web_session(token_hash, username, expires_at)
        }

        fn session(&self, token_hash: &str) -> Result<Option<SessionUser>> {
            lock(&self.0).web_session(token_hash).map(|found| {
                found.map(|session| SessionUser {
                    token_hash: session.token_hash,
                    username: session.username,
                    expires_at: session.expires_at,
                    role: session.role,
                    enabled: session.enabled,
                })
            })
        }

        fn delete_session(&self, token_hash: &str) -> Result<bool> {
            lock(&self.0).delete_web_session(token_hash)
        }

        fn delete_expired_sessions(&self, now: DateTime<Utc>) -> Result<usize> {
            lock(&self.0).delete_expired_web_sessions(now)
        }
    }

    fn test_state(store: Store) -> WebState {
        WebState {
            users: Arc::new(StoreUsers(std::sync::Mutex::new(store))),
            config: Arc::new(RwLock::new(WebConfig::default())),
            cloudflare: None,
            http: reqwest::Client::new(),
            jwks: Arc::new(Mutex::new(None)),
        }
    }

    #[test]
    fn password_roundtrip() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password("correct horse battery staple", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(!verify_password("anything", "not-a-hash"));
    }

    #[test]
    fn grant_matching() {
        let star: Vec<String> = vec!["*".into()];
        let reader: Vec<String> = vec![READ.into()];
        let scoped: Vec<String> = vec!["users".into()];
        assert!(grants(&star, USERS_MANAGE));
        assert!(grants(&reader, READ));
        assert!(!grants(&reader, USERS_MANAGE));
        assert!(grants(&scoped, USERS_MANAGE));
        assert!(!grants(&scoped, READ));
    }

    #[test]
    fn config_parsing() {
        let parsed: WebConfig = serde_json::from_str(
            r#"{
                "roles": {"friend": {"permissions": ["read", "users.manage"]}},
                "cloudflare_users": {"pal@example.com": {"role": "friend"}}
            }"#,
        )
        .unwrap();
        assert_eq!(
            parsed.roles["friend"].permissions,
            vec!["read".to_owned(), "users.manage".to_owned()]
        );
        assert_eq!(parsed.cloudflare_users["pal@example.com"].role, "friend");

        let defaults: WebConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.roles.len(), 2);
        assert!(defaults.cloudflare_users.is_empty());

        let missing: WebConfig =
            serde_json::from_str(r#"{"cloudflare_users": {"x@y.z": {"role": "none"}}}"#).unwrap();
        assert!(
            missing
                .cloudflare_users
                .get("x@y.z")
                .is_some_and(|user| user.role == "none")
        );
    }

    #[test]
    fn default_config_grants() {
        let config = WebConfig::default();
        assert!(grants(&config.roles["admin"].permissions, USERS_MANAGE));
        assert!(grants(&config.roles["viewer"].permissions, READ));
        assert!(!grants(&config.roles["viewer"].permissions, USERS_MANAGE));
    }

    #[test]
    fn tokens_hash_distinctly() {
        let first = new_token();
        let second = new_token();
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
        assert_eq!(token_hash(&first), token_hash(&first));
        assert_ne!(token_hash(&first), token_hash(&second));
    }

    async fn request(port: u16, request: &str, body: Option<&str>) -> (String, Vec<String>) {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let length = body.map_or(0, str::len);
        let payload = format!("{request}\r\nContent-Length: {length}\r\n\r\n");
        client.write_all(payload.as_bytes()).await.unwrap();
        if let Some(body) = body {
            client.write_all(body.as_bytes()).await.unwrap();
        }
        let mut reader = BufReader::new(client);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        let mut headers = Vec::new();
        let mut header = String::new();
        loop {
            header.clear();
            reader.read_line(&mut header).await.unwrap();
            if header == "\r\n" || header.is_empty() {
                break;
            }
            headers.push(header.trim().to_owned());
        }
        (status_line, headers)
    }

    async fn served(state: WebState) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(axum::serve(listener, router(state)).into_future());
        port
    }

    fn session_token(headers: &[String]) -> String {
        let cookie = headers
            .iter()
            .find(|header| header.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .trim();
        cookie
            .strip_prefix("set-cookie: ")
            .or_else(|| cookie.strip_prefix("Set-Cookie: "))
            .unwrap()
            .trim_start_matches(SESSION_COOKIE)
            .trim_start_matches('=')
            .to_owned()
    }

    fn admin_login_body() -> String {
        r#"{"username": "admin", "password": "secret"}"#.to_owned()
    }

    #[tokio::test]
    async fn login_me_and_users_flow() {
        let store = Store::in_memory().unwrap();
        let hash = hash_password("secret").unwrap();
        store
            .insert_web_user("admin", &hash, "admin", Utc::now())
            .unwrap();
        store
            .insert_web_user("pal", &hash_password("pal").unwrap(), "viewer", Utc::now())
            .unwrap();
        let port = served(test_state(store)).await;

        let (status, headers) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(&admin_login_body()),
        )
        .await;
        assert!(status.contains("200"), "login failed: {status}");
        let token = session_token(&headers);

        let (status, _) = request(
            port,
            &format!(
                "GET /auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("200"), "me failed: {status}");

        let (status, _) = request(
            port,
            &format!(
                "GET /auth/users HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("200"), "users failed: {status}");

        let (status, _) = request(
            port,
            &format!(
                "DELETE /auth/users/pal HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("204"), "delete failed: {status}");
    }

    #[tokio::test]
    async fn viewer_cannot_manage_users() {
        let store = Store::in_memory().unwrap();
        let hash = hash_password("palpass").unwrap();
        store
            .insert_web_user("pal", &hash, "viewer", Utc::now())
            .unwrap();
        let port = served(test_state(store)).await;

        let (status, headers) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(r#"{"username":"pal","password":"palpass"}"#),
        )
        .await;
        assert!(status.contains("200"), "login failed: {status}");
        let token = session_token(&headers);

        let (status, _) = request(
            port,
            &format!(
                "GET /auth/users HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("403"), "viewer listed users: {status}");

        let (status, _) = request(port, "GET /auth/users HTTP/1.1\r\nHost: localhost", None).await;
        assert!(status.contains("401"), "anonymous listed users: {status}");
    }

    #[tokio::test]
    async fn bad_credentials_rejected() {
        let store = Store::in_memory().unwrap();
        let hash = hash_password("secret").unwrap();
        store
            .insert_web_user("admin", &hash, "admin", Utc::now())
            .unwrap();
        let port = served(test_state(store)).await;

        let (status, _) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(r#"{"username":"admin","password":"wrong"}"#),
        )
        .await;
        assert!(status.contains("401"), "wrong password accepted: {status}");

        let (status, _) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(r#"{"username":"ghost","password":"wrong"}"#),
        )
        .await;
        assert!(status.contains("401"), "unknown user accepted: {status}");
    }

    #[tokio::test]
    async fn health_is_public() {
        let port = served(test_state(Store::in_memory().unwrap())).await;
        let (status, _) = request(port, "GET /health HTTP/1.1\r\nHost: localhost", None).await;
        assert!(status.contains("200"), "health failed: {status}");
    }

    #[tokio::test]
    async fn logout_invalidates_session() {
        let store = Store::in_memory().unwrap();
        let hash = hash_password("secret").unwrap();
        store
            .insert_web_user("admin", &hash, "admin", Utc::now())
            .unwrap();
        let port = served(test_state(store)).await;

        let (_, headers) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(r#"{"username":"admin","password":"secret"}"#),
        )
        .await;
        let token = session_token(&headers);

        let (status, _) = request(
            port,
            &format!(
                "POST /auth/logout HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("200"), "logout failed: {status}");

        let (status, _) = request(
            port,
            &format!(
                "GET /auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: {SESSION_COOKIE}={token}"
            ),
            None,
        )
        .await;
        assert!(status.contains("401"), "session survived logout: {status}");
    }

    #[tokio::test]
    async fn bearer_token_accepted() {
        let store = Store::in_memory().unwrap();
        let hash = hash_password("secret").unwrap();
        store
            .insert_web_user("admin", &hash, "admin", Utc::now())
            .unwrap();
        let port = served(test_state(store)).await;

        let (_, headers) = request(
            port,
            "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json",
            Some(r#"{"username":"admin","password":"secret"}"#),
        )
        .await;
        let token = session_token(&headers);

        let (status, _) = request(
            port,
            &format!("GET /auth/me HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}"),
            None,
        )
        .await;
        assert!(status.contains("200"), "bearer rejected: {status}");
    }

    #[test]
    fn custom_roles_from_config() {
        let config: WebConfig = serde_json::from_str(
            r#"{"roles": {"friend": {"permissions": ["read", "users.manage"]}}}"#,
        )
        .unwrap();
        assert_eq!(config.roles.len(), 1);
        assert_eq!(
            config.roles["friend"].permissions,
            vec!["read".to_owned(), "users.manage".to_owned()]
        );
        assert!(config.cloudflare_users.is_empty());
    }

    #[test]
    fn empty_roles_map_is_valid() {
        let config: WebConfig =
            serde_json::from_str(r#"{"roles": {}, "cloudflare_users": {}}"#).unwrap();
        assert!(config.roles.is_empty());
        assert_eq!(config.roles, BTreeMap::new());
    }
}
