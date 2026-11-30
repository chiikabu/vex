use std::collections::HashMap;
use std::io::SeekFrom;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::RngCore;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{Client, Response, StatusCode};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

const DEFAULT_CLIENT_ID: &str = "00000000441cc96b";
const DEFAULT_SCOPE: &str = "service::user.auth.xboxlive.com::MBI_SSL";
const BLOB_VERSION: u64 = 1;
pub const CONTRACT_VERSION: u64 = 2;
const SKEW_MS: u64 = 60_000;
const MAX_JSON_BYTES: usize = 512 * 1024;
const MAX_SKIN_BYTES: usize = 256 * 1024;
const MAX_ASSET_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACK_BYTES: usize = 250 * 1024 * 1024;
const MAX_PACK_STASH_BYTES: usize = MAX_PACK_BYTES;
const MAX_PACK_STASH_ENTRIES: usize = 1024;
const PACK_TTL: Duration = Duration::from_secs(120);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PACK_TIMEOUT: Duration = Duration::from_secs(300);
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const SKIN_CACHE_TTL: Duration = Duration::from_secs(600);
const SKIN_CACHE_ENTRIES: usize = 2000;

#[derive(Clone)]
pub struct Endpoints {
    pub devicecode: String,
    pub token: String,
    pub xbl: String,
    pub xsts: String,
    pub mc_login: String,
    pub profile: String,
    pub certificates: String,
    pub join: String,
    pub session_profile: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            devicecode: "https://login.live.com/oauth20_connect.srf".into(),
            token: "https://login.live.com/oauth20_token.srf".into(),
            xbl: "https://user.auth.xboxlive.com/user/authenticate".into(),
            xsts: "https://xsts.auth.xboxlive.com/xsts/authorize".into(),
            mc_login: "https://api.minecraftservices.com/authentication/login_with_xbox".into(),
            profile: "https://api.minecraftservices.com/minecraft/profile".into(),
            certificates: "https://api.minecraftservices.com/player/certificates".into(),
            join: "https://sessionserver.mojang.com/session/minecraft/join".into(),
            session_profile: "https://sessionserver.mojang.com/session/minecraft/profile".into(),
        }
    }
}

struct PackEntry {
    path: PathBuf,
    size: usize,
    expires: Instant,
    inserted: Instant,
}

struct TempPath(PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Debug)]
pub struct PackFile {
    pub file: tokio::fs::File,
    pub size: usize,
    path: PathBuf,
}

pub struct AssetDownload {
    pub bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

struct AssetSpec<'a> {
    hash: &'a str,
    size: usize,
}

impl<'a> AssetSpec<'a> {
    fn parse(body: &'a Value) -> AuthResult<Self> {
        let hash = body.get("hash").and_then(Value::as_str).unwrap_or("");
        if hash.len() != 40
            || !hash
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(AuthError::new(
                "bad_request",
                "a lowercase SHA-1 asset hash is required",
                400,
            ));
        }
        let size = body.get("size").and_then(Value::as_u64).unwrap_or(0);
        if size == 0 || size > MAX_ASSET_BYTES as u64 {
            return Err(AuthError::new(
                "bad_request",
                "asset size must be between 1 and 16777216 bytes",
                400,
            ));
        }
        Ok(Self {
            hash,
            size: size as usize,
        })
    }

    fn url(&self) -> String {
        format!(
            "https://resources.download.minecraft.net/{}/{}",
            &self.hash[..2],
            self.hash
        )
    }
}

impl Drop for PackFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub struct AuthService {
    client: Client,
    endpoints: Endpoints,
    client_id: String,
    scope: String,
    skin_origins: Arc<Vec<String>>,
    pack_hosts_allow: Arc<Vec<String>>,
    pack_dir: PathBuf,
    pack_stash: Arc<Mutex<HashMap<String, PackEntry>>>,
    pack_download: Arc<Semaphore>,
    asset_download: Arc<Semaphore>,
    skin_cache: Arc<Mutex<HashMap<String, (Arc<Vec<u8>>, Instant)>>>,
}

impl Default for AuthService {
    fn default() -> Self {
        Self::new(
            Endpoints::default(),
            vec!["https://textures.minecraft.net".into()],
            Vec::new(),
        )
    }
}

impl Drop for AuthService {
    fn drop(&mut self) {
        let paths: Vec<PathBuf> = self
            .pack_stash
            .lock()
            .unwrap()
            .drain()
            .map(|(_, entry)| entry.path)
            .collect();
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.pack_dir);
    }
}

impl AuthService {
    pub fn new(
        endpoints: Endpoints,
        skin_origins: Vec<String>,
        pack_hosts_allow: Vec<String>,
    ) -> Self {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .read_timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(2)
            .build()
            .expect("HTTP client configuration is valid");
        let mut dir_id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut dir_id);
        Self {
            client,
            endpoints,
            client_id: std::env::var("MSA_CLIENT_ID").unwrap_or_else(|_| DEFAULT_CLIENT_ID.into()),
            scope: std::env::var("MSA_SCOPE").unwrap_or_else(|_| DEFAULT_SCOPE.into()),
            skin_origins: Arc::new(skin_origins),
            pack_hosts_allow: Arc::new(pack_hosts_allow),
            pack_dir: std::env::temp_dir().join(format!("vex-packs-{}", hex(&dir_id))),
            pack_stash: Arc::new(Mutex::new(HashMap::new())),
            pack_download: Arc::new(Semaphore::new(1)),
            asset_download: Arc::new(Semaphore::new(4)),
            skin_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_msa(mut self, client_id: Option<String>, scope: Option<String>) -> Self {
        if let Some(id) = client_id.filter(|v| !v.is_empty()) {
            self.client_id = id;
        }
        if let Some(scope) = scope.filter(|v| !v.is_empty()) {
            self.scope = scope;
        }
        self
    }

    pub async fn dispatch(&self, path: &str, body: &Value) -> (u16, Value) {
        let result = match path {
            "/auth/device/start" => self.device_start().await,
            "/auth/device/poll" => self.device_poll_route(body).await,
            "/auth/session" => self.session_route(body).await,
            "/auth/join" => self.join_route(body).await,
            "/auth/certificates" => self.certificates_route(body).await,
            "/auth/skin" => self.skin_route(body).await,
            "/auth/skin-uuid" => self.skin_by_uuid_route(body).await,
            "/auth/pack" => self.pack_route(body).await,
            "/auth/health" => Ok(json!({
                "ok": true,
                "clientId": self.client_id,
                "stateless": true,
                "contract": CONTRACT_VERSION,
            })),
            _ => Err(AuthError::new(
                "bad_path",
                "auth RPC path is not allowed",
                400,
            )),
        };
        match result {
            Ok(body) => (200, body),
            Err(error) => {
                if error.status >= 500 {
                    eprintln!("[auth] {}: {}", error.code, error.message);
                }
                (error.status, error.body())
            }
        }
    }

    async fn device_start(&self) -> AuthResult<Value> {
        let (status, body) = self
            .post_form(
                &self.endpoints.devicecode,
                &[
                    ("client_id", self.client_id.as_str()),
                    ("scope", self.scope.as_str()),
                    ("response_type", "device_code"),
                ],
            )
            .await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "device_start_failed",
                value_str(&body, "error_description")
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16())),
                502,
            ));
        }
        Ok(json!({
            "deviceCode": body.get("device_code"),
            "userCode": body.get("user_code"),
            "verificationUri": body.get("verification_uri"),
            "expiresIn": body.get("expires_in"),
            "interval": body.get("interval").and_then(Value::as_u64).unwrap_or(5),
            "message": body.get("message"),
        }))
    }

    async fn device_poll_route(&self, request: &Value) -> AuthResult<Value> {
        let device_code = required_str(request, "deviceCode", "deviceCode is required")?;
        let (refresh_token, msa_token) = match self.device_poll(device_code).await? {
            DevicePoll::Pending { slow_down } => {
                return Ok(if slow_down {
                    json!({ "status": "pending", "slowDown": true })
                } else {
                    json!({ "status": "pending" })
                });
            }
            DevicePoll::Ready {
                refresh_token,
                access_token,
            } => (refresh_token, access_token),
        };
        let mc = self.xbox_chain(&msa_token).await?;
        let profile = self.fetch_profile(&mc.access_token).await?;
        Ok(json!({
            "status": "ok",
            "account": blob_from(&refresh_token, &mc, &profile),
            "profile": profile.public(),
        }))
    }

    async fn device_poll(&self, device_code: &str) -> AuthResult<DevicePoll> {
        let (status, body) = self
            .post_form(
                &self.endpoints.token,
                &[
                    ("client_id", self.client_id.as_str()),
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", device_code),
                ],
            )
            .await?;
        if status == StatusCode::OK {
            return Ok(DevicePoll::Ready {
                refresh_token: required_upstream_str(
                    &body,
                    "refresh_token",
                    "device token response",
                )?
                .into(),
                access_token: required_upstream_str(
                    &body,
                    "access_token",
                    "device token response",
                )?
                .into(),
            });
        }
        match value_str(&body, "error") {
            Some("authorization_pending") => Ok(DevicePoll::Pending { slow_down: false }),
            Some("slow_down") => Ok(DevicePoll::Pending { slow_down: true }),
            Some("authorization_declined") => Err(AuthError::new(
                "declined",
                "the user declined the sign-in",
                403,
            )),
            Some("expired_token") => Err(AuthError::new(
                "expired",
                "the device code expired; start again",
                408,
            )),
            error => Err(AuthError::upstream(
                "device_poll_failed",
                value_str(&body, "error_description")
                    .or(error)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("HTTP {}", status.as_u16())),
                502,
            )),
        }
    }

    async fn session_route(&self, request: &Value) -> AuthResult<Value> {
        let session = self
            .ensure(request.get("account").unwrap_or(&Value::Null))
            .await?;
        Ok(json!({
            "account": session.account,
            "profile": session.profile,
            "expiresAt": session.expires_at,
            "refreshed": session.refreshed,
        }))
    }

    async fn ensure(&self, account: &Value) -> AuthResult<Session> {
        let refresh_token = account
            .get("msa")
            .and_then(|v| v.get("refreshToken"))
            .and_then(Value::as_str)
            .filter(|_| account.get("v").and_then(Value::as_u64) == Some(BLOB_VERSION))
            .ok_or_else(|| reauth("no stored account; run the device flow"))?;
        let live_token = account
            .get("mc")
            .and_then(|v| v.get("accessToken"))
            .and_then(Value::as_str);
        let expires_at = account
            .get("mc")
            .and_then(|v| v.get("expiresAt"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let profile = account.get("profile").filter(|p| {
            p.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty())
        });
        if expires_at.saturating_sub(SKEW_MS) > now_ms() {
            if let (Some(mc_token), Some(profile)) = (live_token, profile) {
                return Ok(Session {
                    account: account.clone(),
                    mc_token: mc_token.into(),
                    profile: profile.clone(),
                    expires_at,
                    refreshed: false,
                });
            }
        }
        let msa = self.refresh_msa(refresh_token).await?;
        let mc = self.xbox_chain(&msa.access_token).await?;
        let profile = self.fetch_profile(&mc.access_token).await?;
        Ok(Session {
            account: blob_from(&msa.refresh_token, &mc, &profile),
            mc_token: mc.access_token,
            profile: profile.public(),
            expires_at: mc.expires_at,
            refreshed: true,
        })
    }

    async fn refresh_msa(&self, refresh_token: &str) -> AuthResult<MsaToken> {
        let (status, body) = self
            .post_form(
                &self.endpoints.token,
                &[
                    ("client_id", self.client_id.as_str()),
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token),
                    ("scope", self.scope.as_str()),
                ],
            )
            .await?;
        if status != StatusCode::OK {
            return Err(reauth(
                value_str(&body, "error_description")
                    .unwrap_or("the refresh token is no longer valid"),
            ));
        }
        Ok(MsaToken {
            access_token: required_upstream_str(&body, "access_token", "refresh response")?.into(),
            refresh_token: value_str(&body, "refresh_token")
                .unwrap_or(refresh_token)
                .into(),
        })
    }

    async fn xbox_chain(&self, msa_access_token: &str) -> AuthResult<McToken> {
        let (status, xbl) = self
            .post_json(
                &self.endpoints.xbl,
                &json!({
                    "Properties": {
                        "AuthMethod": "RPS",
                        "SiteName": "user.auth.xboxlive.com",
                        "RpsTicket": format!("t={msa_access_token}"),
                    },
                    "RelyingParty": "http://auth.xboxlive.com",
                    "TokenType": "JWT",
                }),
            )
            .await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "xbl_failed",
                format!("Xbox Live rejected the token (HTTP {})", status.as_u16()),
                502,
            ));
        }
        let user_hash = xbl
            .pointer("/DisplayClaims/xui/0/uhs")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AuthError::upstream("xbl_failed", "Xbox Live returned no user hash", 502)
            })?;
        let xbl_token = required_upstream_str(&xbl, "Token", "Xbox Live response")?;
        let (status, xsts) = self
            .post_json(
                &self.endpoints.xsts,
                &json!({
                    "Properties": { "SandboxId": "RETAIL", "UserTokens": [xbl_token] },
                    "RelyingParty": "rp://api.minecraftservices.com/",
                    "TokenType": "JWT",
                }),
            )
            .await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "xsts_failed",
                xsts_reason(status, &xsts),
                403,
            ));
        }
        let xsts_token = required_upstream_str(&xsts, "Token", "XSTS response")?;
        let (status, body) = self
            .post_json(
                &self.endpoints.mc_login,
                &json!({ "identityToken": format!("XBL3.0 x={user_hash};{xsts_token}") }),
            )
            .await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "mc_login_failed",
                format!("Minecraft services said HTTP {}", status.as_u16()),
                502,
            ));
        }
        Ok(McToken {
            access_token: required_upstream_str(&body, "access_token", "Minecraft login response")?
                .into(),
            expires_at: now_ms()
                + body
                    .get("expires_in")
                    .and_then(Value::as_u64)
                    .unwrap_or(86_400)
                    * 1000,
        })
    }

    async fn fetch_profile(&self, mc_token: &str) -> AuthResult<Profile> {
        let response = self
            .client
            .get(&self.endpoints.profile)
            .header(AUTHORIZATION, format!("Bearer {mc_token}"))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("profile_failed", e))?;
        let status = response.status();
        let body = read_json(response).await?;
        if status == StatusCode::NOT_FOUND {
            return Err(AuthError::new(
                "no_profile",
                "this account does not own Minecraft: Java Edition",
                403,
            ));
        }
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "profile_failed",
                format!("HTTP {}", status.as_u16()),
                502,
            ));
        }
        let skin = body
            .get("skins")
            .and_then(Value::as_array)
            .and_then(|skins| {
                skins
                    .iter()
                    .find(|skin| value_str(skin, "state") == Some("ACTIVE"))
            });
        Ok(Profile {
            id: required_upstream_str(&body, "id", "profile response")?.into(),
            name: required_upstream_str(&body, "name", "profile response")?.into(),
            skin_url: skin
                .and_then(|skin| value_str(skin, "url"))
                .map(str::to_owned),
            model: skin.map(|skin| {
                if value_str(skin, "variant") == Some("SLIM") {
                    "slim".to_string()
                } else {
                    "classic".to_string()
                }
            }),
        })
    }

    async fn join_route(&self, request: &Value) -> AuthResult<Value> {
        let server_id = required_str(request, "serverId", "serverId is required")?;
        let public_key_text =
            required_str(request, "publicKey", "publicKey (base64 DER) is required")?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(public_key_text)
            .map_err(|_| bad_public_key())?;
        let key = RsaPublicKey::from_public_key_der(&der).map_err(|_| bad_public_key())?;
        let session = self
            .ensure(request.get("account").unwrap_or(&Value::Null))
            .await?;
        let mut secret = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let hash = server_hash(server_id, &secret, &der);
        let response = self
            .client
            .post(&self.endpoints.join)
            .header(CONTENT_TYPE, "application/json")
            .json(&json!({
                "accessToken": session.mc_token,
                "selectedProfile": session.profile.get("id"),
                "serverId": hash,
            }))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("join_failed", e))?;
        let status = response.status();
        if status != StatusCode::NO_CONTENT && status != StatusCode::OK {
            let body = read_json(response).await?;
            return Err(AuthError::upstream(
                "join_failed",
                value_str(&body, "errorMessage")
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("sessionserver said HTTP {}", status.as_u16())),
                502,
            ));
        }
        let mut rng = rand::rngs::OsRng;
        let encrypted_secret = key
            .encrypt(&mut rng, Pkcs1v15Encrypt, &secret)
            .map_err(|_| AuthError::upstream("join_failed", "RSA encryption failed", 500))?;
        let encrypted_verify = match request
            .get("verifyToken")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            Some(value) => {
                let token = base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map_err(|_| AuthError::new("bad_request", "verifyToken is not base64", 400))?;
                Some(
                    key.encrypt(&mut rng, Pkcs1v15Encrypt, &token)
                        .map_err(|_| {
                            AuthError::upstream("join_failed", "RSA encryption failed", 500)
                        })?,
                )
            }
            None => None,
        };
        let b64 = &base64::engine::general_purpose::STANDARD;
        Ok(json!({
            "account": session.account,
            "profile": session.profile,
            "serverIdHash": hash,
            "sharedSecret": b64.encode(secret),
            "encryptedSharedSecret": b64.encode(encrypted_secret),
            "encryptedVerifyToken": encrypted_verify.map(|bytes| b64.encode(bytes)),
        }))
    }

    async fn certificates_route(&self, request: &Value) -> AuthResult<Value> {
        let session = self
            .ensure(request.get("account").unwrap_or(&Value::Null))
            .await?;
        let response = self
            .client
            .post(&self.endpoints.certificates)
            .header(AUTHORIZATION, format!("Bearer {}", session.mc_token))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("certificates_failed", e))?;
        let status = response.status();
        let body = read_json(response).await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "certificates_failed",
                format!("HTTP {}", status.as_u16()),
                502,
            ));
        }
        Ok(json!({
            "account": session.account,
            "profile": session.profile,
            "privateKey": body.pointer("/keyPair/privateKey"),
            "publicKey": body.pointer("/keyPair/publicKey"),
            "publicKeySignature": body.get("publicKeySignature").cloned().unwrap_or(Value::Null),
            "publicKeySignatureV2": body.get("publicKeySignatureV2").cloned().unwrap_or(Value::Null),
            "expiresAt": body.get("expiresAt"),
            "refreshedAfter": body.get("refreshedAfter"),
        }))
    }

    async fn skin_route(&self, request: &Value) -> AuthResult<Value> {
        let session = self
            .ensure(request.get("account").unwrap_or(&Value::Null))
            .await?;
        let profile = self.fetch_profile(&session.mc_token).await?;
        let png = match profile.skin_url.as_deref() {
            Some(url) => Some(self.fetch_texture_png(url).await?),
            None => None,
        };
        Ok(json!({
            "account": session.account,
            "profile": session.profile,
            "skinPng": png.map(|bytes| base64::engine::general_purpose::STANDARD.encode(&bytes[..])),
            "model": profile.model,
        }))
    }

    async fn skin_by_uuid_route(&self, request: &Value) -> AuthResult<Value> {
        let uuid = required_str(request, "uuid", "a uuid is required")?;
        if !(32..=36).contains(&uuid.len())
            || !uuid
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Err(AuthError::new("bad_request", "a uuid is required", 400));
        }
        if let Some(url) = request
            .get("url")
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
        {
            let png = self.fetch_texture_png(url).await?;
            return Ok(json!({
                "skinPng": base64::engine::general_purpose::STANDARD.encode(&png[..]),
                "model": Value::Null,
            }));
        }
        let clean: String = uuid
            .bytes()
            .filter(|byte| *byte != b'-')
            .map(|byte| (byte as char).to_ascii_lowercase())
            .collect();
        let response = self
            .client
            .get(format!("{}/{}", self.endpoints.session_profile, clean))
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("profile_failed", e))?;
        let status = response.status();
        if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_FOUND {
            return Ok(json!({ "skinPng": Value::Null, "model": Value::Null }));
        }
        let body = read_json(response).await?;
        if status != StatusCode::OK {
            return Err(AuthError::upstream(
                "profile_failed",
                format!("sessionserver said HTTP {}", status.as_u16()),
                502,
            ));
        }
        let Some(encoded) = body
            .get("properties")
            .and_then(Value::as_array)
            .and_then(|properties| {
                properties
                    .iter()
                    .find(|property| value_str(property, "name") == Some("textures"))
            })
            .and_then(|property| value_str(property, "value"))
        else {
            return Ok(json!({ "skinPng": Value::Null, "model": Value::Null }));
        };
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .ok_or_else(|| {
                AuthError::upstream(
                    "skin_failed",
                    "the profile returned an unparseable textures property",
                    502,
                )
            })?;
        let Some(skin) = decoded.pointer("/textures/SKIN") else {
            return Ok(json!({ "skinPng": Value::Null, "model": Value::Null }));
        };
        let Some(url) = value_str(skin, "url") else {
            return Ok(json!({ "skinPng": Value::Null, "model": Value::Null }));
        };
        let model = if skin.pointer("/metadata/model").and_then(Value::as_str) == Some("slim") {
            "slim"
        } else {
            "classic"
        };
        let png = self.fetch_texture_png(url).await?;
        Ok(json!({
            "skinPng": base64::engine::general_purpose::STANDARD.encode(&png[..]),
            "model": model,
        }))
    }

    async fn fetch_texture_png(&self, raw_url: &str) -> AuthResult<Arc<Vec<u8>>> {
        let url = canonical_skin_url(raw_url)?;
        let origin = url.origin().ascii_serialization();
        if !self.skin_origins.iter().any(|allowed| allowed == &origin) {
            return Err(AuthError::upstream(
                "skin_rejected",
                format!("refusing to fetch a skin from {origin}"),
                502,
            ));
        }
        let key = url.as_str().to_owned();
        let now = Instant::now();
        if let Some((png, expires)) = self.skin_cache.lock().unwrap().get(&key) {
            if *expires > now {
                return Ok(png.clone());
            }
        }
        let png = Arc::new(self.download_texture_png(url).await?);
        let mut cache = self.skin_cache.lock().unwrap();
        if cache.len() >= SKIN_CACHE_ENTRIES {
            cache.retain(|_, (_, expires)| *expires > now);
            if cache.len() >= SKIN_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (png.clone(), now + SKIN_CACHE_TTL));
        Ok(png)
    }

    async fn download_texture_png(&self, url: Url) -> AuthResult<Vec<u8>> {
        let response = self
            .client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("skin_failed", e))?;
        if response.status() != StatusCode::OK {
            return Err(AuthError::upstream(
                "skin_failed",
                format!("texture host said HTTP {}", response.status().as_u16()),
                502,
            ));
        }
        let bytes = read_bytes(
            response,
            MAX_SKIN_BYTES,
            "skin_failed",
            "the texture is too large to be a skin",
        )
        .await?;
        if !bytes.starts_with(PNG_MAGIC) {
            return Err(AuthError::upstream(
                "skin_failed",
                "the texture host did not return a PNG",
                502,
            ));
        }
        Ok(bytes)
    }

    async fn pack_route(&self, request: &Value) -> AuthResult<Value> {
        let raw_url = required_str(request, "url", "a url is required")?;
        let field = |name: &str| {
            request
                .get(name)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty() && v.len() <= 64 && v.chars().all(|c| c.is_ascii_graphic()))
                .map(str::to_owned)
        };
        let mut headers: Vec<(&'static str, String)> = Vec::new();
        for (header, name) in [
            ("X-Minecraft-Username", "username"),
            ("X-Minecraft-UUID", "uuid"),
            ("X-Minecraft-Version", "version"),
            ("X-Minecraft-Version-ID", "versionId"),
            ("X-Minecraft-Pack-Format", "packFormat"),
        ] {
            if let Some(value) = field(name) {
                headers.push((header, value));
            }
        }
        if let Some(version) = field("version") {
            headers.push(("User-Agent", format!("Minecraft Java/{version}")));
        }
        let (hash, size) = self.stage_pack(raw_url, &headers).await?;
        Ok(json!({ "hash": hash, "size": size }))
    }

    pub async fn asset(&self, body: &Value) -> AuthResult<AssetDownload> {
        let spec = AssetSpec::parse(body)?;
        let permit = self
            .asset_download
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                AuthError::upstream(
                    "asset_busy",
                    "asset download limit reached; retry later",
                    503,
                )
            })?;
        let response = self
            .client
            .get(spec.url())
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("asset_failed", e))?;
        let bytes = read_asset(response, &spec).await?;
        Ok(AssetDownload {
            bytes,
            _permit: permit,
        })
    }

    async fn stage_pack(
        &self,
        raw_url: &str,
        headers: &[(&'static str, String)],
    ) -> AuthResult<(String, usize)> {
        let _download = self
            .pack_download
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::upstream("pack_failed", "pack staging is unavailable", 503))?;
        let mut url = Url::parse(raw_url)
            .map_err(|_| AuthError::new("bad_request", "the pack url is unparseable", 400))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(AuthError::upstream(
                "pack_rejected",
                "a resource pack url must be http or https",
                502,
            ));
        }
        let mut redirects = 0usize;
        let response = loop {
            self.assert_public_host(&url).await?;
            let mut get = self.client.get(url.clone()).timeout(PACK_TIMEOUT);
            for (header, value) in headers {
                get = get.header(*header, value);
            }
            let response = get
                .send()
                .await
                .map_err(|e| upstream_transport("pack_failed", e))?;
            if response.status().is_redirection() {
                redirects += 1;
                if redirects > 10 {
                    return Err(AuthError::upstream(
                        "pack_failed",
                        "pack redirected too many times",
                        502,
                    ));
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| {
                        AuthError::upstream("pack_failed", "pack redirect had no location", 502)
                    })?;
                url = url.join(location).map_err(|_| {
                    AuthError::upstream("pack_failed", "pack redirect was invalid", 502)
                })?;
                continue;
            }
            break response;
        };
        if response.status() != StatusCode::OK {
            return Err(AuthError::upstream(
                "pack_failed",
                format!("the pack host said HTTP {}", response.status().as_u16()),
                502,
            ));
        }
        self.write_pack(response).await
    }

    async fn assert_public_host(&self, url: &Url) -> AuthResult<()> {
        let host = url
            .host_str()
            .ok_or_else(|| AuthError::new("bad_request", "the pack url is unparseable", 400))?;
        let lower = host.to_ascii_lowercase();
        if self
            .pack_hosts_allow
            .iter()
            .any(|allowed| allowed == &lower)
        {
            return Ok(());
        }
        if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
            return Err(AuthError::upstream(
                "pack_rejected",
                format!("refusing to fetch a pack from {host}"),
                502,
            ));
        }
        let addresses: Vec<IpAddr> = match host.parse() {
            Ok(address) => vec![address],
            Err(_) => tokio::net::lookup_host((host, url.port_or_known_default().unwrap_or(80)))
                .await
                .map_err(|_| {
                    AuthError::upstream("pack_failed", format!("cannot resolve {host}"), 502)
                })?
                .map(|address| address.ip())
                .collect(),
        };
        if addresses.iter().any(|address| !ip_is_public(*address)) {
            return Err(AuthError::upstream(
                "pack_rejected",
                format!("refusing to fetch a pack from a private address ({host})"),
                502,
            ));
        }
        Ok(())
    }

    async fn write_pack(&self, mut response: Response) -> AuthResult<(String, usize)> {
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PACK_BYTES as u64)
        {
            return Err(AuthError::upstream(
                "pack_failed",
                "the resource pack is too large",
                502,
            ));
        }
        let directory = &self.pack_dir;
        tokio::fs::create_dir_all(directory).await.map_err(|e| {
            AuthError::upstream(
                "pack_failed",
                format!("cannot create pack staging directory: {e}"),
                500,
            )
        })?;
        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let path = directory.join(hex(&random));
        let cleanup = TempPath(path.clone());
        let mut file = tokio::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .await
            .map_err(|e| {
                AuthError::upstream("pack_failed", format!("cannot stage pack: {e}"), 500)
            })?;
        let mut hash = Sha1::new();
        let mut size = 0usize;
        let mut prefix = Vec::with_capacity(4);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| upstream_transport("pack_failed", e))?
        {
            size = size.saturating_add(chunk.len());
            if size > MAX_PACK_BYTES {
                let _ = tokio::fs::remove_file(&path).await;
                return Err(AuthError::upstream(
                    "pack_failed",
                    "the resource pack is too large",
                    502,
                ));
            }
            if prefix.len() < 4 {
                let take = (4 - prefix.len()).min(chunk.len());
                prefix.extend_from_slice(&chunk[..take]);
            }
            hash.update(&chunk);
            file.write_all(&chunk).await.map_err(|e| {
                AuthError::upstream("pack_failed", format!("cannot stage pack: {e}"), 500)
            })?;
        }
        if prefix.len() < 4 || !prefix.starts_with(b"PK") {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(AuthError::upstream(
                "pack_failed",
                "the pack host did not return a zip",
                502,
            ));
        }
        file.flush().await.map_err(|e| {
            AuthError::upstream("pack_failed", format!("cannot stage pack: {e}"), 500)
        })?;
        let digest = hash.finalize();
        let hash_text = hex(&digest);
        self.insert_pack(hash_text.clone(), path, size).await;
        std::mem::forget(cleanup);
        Ok((hash_text, size))
    }

    async fn insert_pack(&self, hash: String, path: PathBuf, size: usize) {
        let now = Instant::now();
        let mut remove = Vec::new();
        {
            let mut stash = self.pack_stash.lock().unwrap();
            stash.retain(|_, entry| {
                if entry.expires <= now {
                    remove.push(entry.path.clone());
                    false
                } else {
                    true
                }
            });
            while stash.len() >= MAX_PACK_STASH_ENTRIES
                || stash.values().map(|entry| entry.size).sum::<usize>() + size
                    > MAX_PACK_STASH_BYTES
            {
                let Some(oldest) = stash
                    .iter()
                    .min_by_key(|(_, entry)| entry.inserted)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                if let Some(entry) = stash.remove(&oldest) {
                    remove.push(entry.path);
                }
            }
            if let Some(old) = stash.insert(
                hash.clone(),
                PackEntry {
                    path,
                    size,
                    expires: now + PACK_TTL,
                    inserted: now,
                },
            ) {
                remove.push(old.path);
            }
        }
        for path in remove {
            let _ = tokio::fs::remove_file(path).await;
        }
        let stash = self.pack_stash.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PACK_TTL).await;
            let expired = {
                let mut stash = stash.lock().unwrap();
                if stash
                    .get(&hash)
                    .is_some_and(|entry| entry.expires <= Instant::now())
                {
                    stash.remove(&hash).map(|entry| entry.path)
                } else {
                    None
                }
            };
            if let Some(path) = expired {
                let _ = tokio::fs::remove_file(path).await;
            }
        });
    }

    pub async fn take_pack(&self, hash: &str) -> Result<PackFile, AuthError> {
        if hash.len() != 40
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(AuthError::new(
                "bad_request",
                "a pack hash is required",
                400,
            ));
        }
        let entry = self.pack_stash.lock().unwrap().remove(hash);
        let Some(entry) = entry else {
            return Err(AuthError::new(
                "pack_expired",
                "that pack is no longer staged; request it again",
                404,
            ));
        };
        if entry.expires <= Instant::now() {
            let _ = tokio::fs::remove_file(entry.path).await;
            return Err(AuthError::new(
                "pack_expired",
                "that pack is no longer staged; request it again",
                404,
            ));
        }
        let mut file = tokio::fs::File::open(&entry.path).await.map_err(|_| {
            AuthError::new(
                "pack_expired",
                "that pack is no longer staged; request it again",
                404,
            )
        })?;
        file.seek(SeekFrom::Start(0)).await.map_err(|e| {
            AuthError::upstream("pack_failed", format!("cannot read staged pack: {e}"), 500)
        })?;
        Ok(PackFile {
            file,
            size: entry.size,
            path: entry.path,
        })
    }

    async fn post_json(&self, url: &str, body: &Value) -> AuthResult<(StatusCode, Value)> {
        let response = self
            .client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header("accept", "application/json")
            .json(body)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("upstream_unavailable", e))?;
        let status = response.status();
        Ok((status, read_json(response).await?))
    }

    async fn post_form(
        &self,
        url: &str,
        fields: &[(&str, &str)],
    ) -> AuthResult<(StatusCode, Value)> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        let response = self
            .client
            .post(url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| upstream_transport("upstream_unavailable", e))?;
        let status = response.status();
        Ok((status, read_json(response).await?))
    }
}

#[derive(Debug)]
pub struct AuthError {
    pub code: &'static str,
    pub message: String,
    pub status: u16,
}

impl AuthError {
    fn new(code: &'static str, message: impl Into<String>, status: u16) -> Self {
        Self {
            code,
            message: message.into(),
            status,
        }
    }

    fn upstream(code: &'static str, message: impl Into<String>, status: u16) -> Self {
        Self::new(code, message, status)
    }

    pub fn body(&self) -> Value {
        json!({ "error": self.code, "message": self.message })
    }
}

type AuthResult<T> = Result<T, AuthError>;

struct MsaToken {
    access_token: String,
    refresh_token: String,
}

enum DevicePoll {
    Pending {
        slow_down: bool,
    },
    Ready {
        refresh_token: String,
        access_token: String,
    },
}

struct McToken {
    access_token: String,
    expires_at: u64,
}

struct Profile {
    id: String,
    name: String,
    skin_url: Option<String>,
    model: Option<String>,
}

impl Profile {
    fn public(&self) -> Value {
        json!({ "id": self.id, "name": self.name })
    }
}

struct Session {
    account: Value,
    mc_token: String,
    profile: Value,
    expires_at: u64,
    refreshed: bool,
}

fn blob_from(refresh_token: &str, mc: &McToken, profile: &Profile) -> Value {
    json!({
        "v": BLOB_VERSION,
        "msa": { "refreshToken": refresh_token },
        "mc": { "accessToken": mc.access_token, "expiresAt": mc.expires_at },
        "profile": profile.public(),
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn required_str<'a>(body: &'a Value, key: &str, message: &'static str) -> AuthResult<&'a str> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| AuthError::new("bad_request", message, 400))
}

fn value_str<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(Value::as_str)
}

fn required_upstream_str<'a>(body: &'a Value, key: &str, response: &str) -> AuthResult<&'a str> {
    value_str(body, key).ok_or_else(|| {
        AuthError::upstream("upstream_invalid", format!("{response} omitted {key}"), 502)
    })
}

fn reauth(message: impl Into<String>) -> AuthError {
    AuthError::new("reauth_required", message, 401)
}

fn bad_public_key() -> AuthError {
    AuthError::new(
        "bad_request",
        "publicKey is not a base64 SPKI DER RSA key",
        400,
    )
}

fn upstream_transport(code: &'static str, error: reqwest::Error) -> AuthError {
    let message = if error.is_timeout() {
        "upstream request timed out".to_string()
    } else {
        "upstream request failed".to_string()
    };
    AuthError::upstream(code, message, 502)
}

async fn read_json(response: Response) -> AuthResult<Value> {
    let bytes = read_bytes(
        response,
        MAX_JSON_BYTES,
        "upstream_invalid",
        "upstream response is too large",
    )
    .await?;
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    Ok(serde_json::from_slice(&bytes).unwrap_or_else(
        |_| json!({ "_raw": String::from_utf8_lossy(&bytes[..bytes.len().min(200)]) }),
    ))
}

async fn read_asset(response: Response, spec: &AssetSpec<'_>) -> AuthResult<Vec<u8>> {
    if response.status() != StatusCode::OK {
        return Err(AuthError::upstream(
            "asset_failed",
            "the asset host did not return HTTP 200",
            502,
        ));
    }
    let bytes = read_bytes(
        response,
        spec.size,
        "asset_invalid",
        "asset exceeds expected size",
    )
    .await?;
    if bytes.len() != spec.size || hex(&Sha1::digest(&bytes)) != spec.hash {
        return Err(AuthError::upstream(
            "asset_invalid",
            "asset hash or size mismatch",
            502,
        ));
    }
    Ok(bytes)
}

async fn read_bytes(
    mut response: Response,
    limit: usize,
    code: &'static str,
    too_large: &'static str,
) -> AuthResult<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(AuthError::upstream(code, too_large, 502));
    }
    let mut bytes =
        Vec::with_capacity(response.content_length().unwrap_or(0).min(limit as u64) as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| upstream_transport(code, e))?
    {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(AuthError::upstream(code, too_large, 502));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn xsts_reason(status: StatusCode, body: &Value) -> String {
    let code = body
        .get("XErr")
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default();
    match code.as_str() {
        "2148916233" => {
            "this Microsoft account has no Xbox profile -- create one at xbox.com first".into()
        }
        "2148916235" => "Xbox Live is not available in this account's country".into(),
        "2148916238" => "this is a child account and needs to be added to a family group".into(),
        "2148916227" => "this account was banned from Xbox Live".into(),
        _ => value_str(body, "Message")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("XSTS refused the token (HTTP {})", status.as_u16())),
    }
}

pub fn mc_hex_digest(digest: &[u8]) -> String {
    let mut magnitude = digest.to_vec();
    let negative = magnitude.first().is_some_and(|byte| byte & 0x80 != 0);
    if negative {
        let mut carry = 1u16;
        for byte in magnitude.iter_mut().rev() {
            let value = (!*byte as u16 & 0xff) + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
    }
    let hex = hex(&magnitude);
    let trimmed = hex.trim_start_matches('0');
    let value = if trimmed.is_empty() { "0" } else { trimmed };
    if negative {
        format!("-{value}")
    } else {
        value.into()
    }
}

pub fn server_hash(server_id: &str, shared_secret: &[u8], public_key_der: &[u8]) -> String {
    let mut hash = Sha1::new();
    hash.update(
        server_id
            .chars()
            .map(|character| character as u32 as u8)
            .collect::<Vec<_>>(),
    );
    hash.update(shared_secret);
    hash.update(public_key_der);
    mc_hex_digest(&hash.finalize())
}

fn canonical_skin_url(raw: &str) -> AuthResult<Url> {
    let mut url = Url::parse(raw)
        .map_err(|_| AuthError::upstream("skin_failed", "unparseable skin URL", 502))?;
    if url.scheme() == "http" && url.host_str() == Some("textures.minecraft.net") {
        url.set_scheme("https")
            .expect("http and https are valid URL schemes");
    }
    Ok(url)
}

pub fn ip_is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b)))
        }
        IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4_mapped() {
                return ip_is_public(IpAddr::V4(ipv4));
            }
            !(ip == Ipv6Addr::UNSPECIFIED
                || ip == Ipv6Addr::LOCALHOST
                || ip.is_unicast_link_local()
                || (ip.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn asset_response(status: u16, headers: &str, body: &[u8]) -> Response {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let response = format!("HTTP/1.1 {status} Test\r\n{headers}Connection: close\r\n\r\n");
        let bytes = body.to_vec();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncReadExt;
            let mut request = [0u8; 4096];
            socket.read(&mut request).await.unwrap();
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.write_all(&bytes).await.unwrap();
        });
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("http://{address}/asset"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn asset_bytes_require_expected_hash_size_and_success_without_redirects() {
        let body = json!({"hash": "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed", "size": 11,
                          "url": "http://127.0.0.1/private"});
        let spec = AssetSpec::parse(&body).unwrap();
        assert_eq!(
            spec.url(),
            "https://resources.download.minecraft.net/2a/2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
        );
        let response = asset_response(200, "Content-Length: 11\r\n", b"hello world").await;
        assert_eq!(read_asset(response, &spec).await.unwrap(), b"hello world");

        for (status, headers, bytes) in [
            (
                302,
                "Location: http://127.0.0.1/private\r\nContent-Length: 0\r\n",
                &b""[..],
            ),
            (200, "Content-Length: 11\r\n", &b"wrong bytes"[..]),
            (200, "Content-Length: 5\r\n", &b"hello"[..]),
            (200, "Content-Length: 12\r\n", &b"hello world!"[..]),
            (
                200,
                "Transfer-Encoding: chunked\r\n",
                &b"c\r\nhello world!\r\n0\r\n\r\n"[..],
            ),
        ] {
            let response = asset_response(status, headers, bytes).await;
            assert_eq!(read_asset(response, &spec).await.unwrap_err().status, 502);
        }
    }

    #[tokio::test]
    async fn asset_requests_refuse_full_response_budget_before_network_work() {
        let auth = AuthService::default();
        let permits: Vec<_> = (0..4)
            .map(|_| auth.asset_download.clone().try_acquire_owned().unwrap())
            .collect();
        let body = json!({"hash": "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed", "size": 11});
        let error = auth.asset(&body).await.err().unwrap();
        assert_eq!(error.status, 503);
        assert_eq!(error.body()["error"], "asset_busy");
        drop(permits);
    }

    #[tokio::test]
    async fn pack_writer_still_rejects_non_zip_asset_bytes() {
        let auth = AuthService::default();
        let response = asset_response(200, "Content-Length: 11\r\n", b"hello world").await;
        let error = auth.write_pack(response).await.unwrap_err();
        assert_eq!(error.status, 502);
        assert_eq!(
            error.body()["message"],
            "the pack host did not return a zip"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_asset_response_times_out_and_releases_its_budget() {
        let budget = Arc::new(Semaphore::new(1));
        let asset = AssetDownload {
            bytes: b"hello world".to_vec(),
            _permit: budget.clone().try_acquire_owned().unwrap(),
        };
        assert_eq!(budget.available_permits(), 0);
        let (mut socket, _unread) = tokio::io::duplex(1);
        let config = crate::Config::default();
        let error = tokio::time::timeout(
            Duration::from_secs(61),
            crate::respond_asset(&mut socket, asset, &config),
        )
        .await
        .expect("a stalled response must finish before the outer deadline")
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(budget.available_permits(), 1);
    }

    #[test]
    fn minecraft_hash_vectors_match() {
        let digest = |text: &str| Sha1::digest(text.as_bytes());
        assert_eq!(
            mc_hex_digest(&digest("Notch")),
            "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48"
        );
        assert_eq!(
            mc_hex_digest(&digest("jeb_")),
            "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1"
        );
        assert_eq!(
            mc_hex_digest(&digest("simon")),
            "88e16a1019277b15d58faf0541e11910eb756f6"
        );
    }

    #[test]
    fn private_addresses_are_rejected() {
        for address in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.5",
            "172.31.9.9",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!ip_is_public(address.parse().unwrap()), "{address}");
        }
        assert!(ip_is_public(IpAddr::V4(std::net::Ipv4Addr::new(
            8, 8, 8, 8
        ))));
        assert!(ip_is_public("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn skin_origin_is_canonicalized() {
        let url = canonical_skin_url("http://textures.minecraft.net/texture/abc").unwrap();
        assert_eq!(url.as_str(), "https://textures.minecraft.net/texture/abc");
    }
}
