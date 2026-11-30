use std::sync::{Arc, Mutex};

use base64::Engine;
use vex::auth::{AuthService, Endpoints};
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4];
const ZIP: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

#[derive(Default)]
struct State {
    polls: usize,
    refreshes: usize,
    refresh_ok: bool,
    xbl_ok: bool,
    skin_url: Option<String>,
    skin_model: Option<String>,
    texture_hits: usize,
    pack_hits: usize,
    join: Option<Value>,
}

struct Mock {
    origin: String,
    state: Arc<Mutex<State>>,
}

impl Mock {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            refresh_ok: true,
            xbl_ok: true,
            ..State::default()
        }));
        let task_state = state.clone();
        let task_origin = origin.clone();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let state = task_state.clone();
                let origin = task_origin.clone();
                tokio::spawn(async move { serve(socket, state, &origin).await });
            }
        });
        Self { origin, state }
    }

    fn auth(&self, trust_assets: bool) -> AuthService {
        let endpoint = |path: &str| format!("{}{path}", self.origin);
        AuthService::new(
            Endpoints {
                devicecode: endpoint("/devicecode"),
                token: endpoint("/token"),
                xbl: endpoint("/xbl"),
                xsts: endpoint("/xsts"),
                mc_login: endpoint("/mclogin"),
                profile: endpoint("/profile"),
                certificates: endpoint("/certificates"),
                join: endpoint("/join"),
                session_profile: endpoint("/sessionprofile"),
            },
            if trust_assets {
                vec![self.origin.clone()]
            } else {
                vec!["https://textures.minecraft.net".into()]
            },
            if trust_assets {
                vec!["127.0.0.1".into()]
            } else {
                Vec::new()
            },
        )
    }
}

async fn serve(mut socket: TcpStream, state: Arc<Mutex<State>>, origin: &str) {
    let mut raw = Vec::new();
    let header_end = loop {
        let mut chunk = [0u8; 2048];
        let Ok(n) = socket.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(str::trim)
                .and_then(|value| value.parse::<usize>().ok())
        })
        .unwrap_or(0);
    while raw.len() < header_end + 4 + length {
        let mut chunk = [0u8; 2048];
        let n = socket.read(&mut chunk).await.unwrap();
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let first = head.lines().next().unwrap();
    let path = first.split_whitespace().nth(1).unwrap();
    if path == "/large-pack.zip" || path == "/oversized-pack.zip" {
        let length = if path == "/large-pack.zip" {
            65 * 1024 * 1024
        } else {
            250 * 1024 * 1024 + 1
        };
        let head =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
        if path == "/large-pack.zip" {
            let mut chunk = [0u8; 64 * 1024];
            chunk[..4].copy_from_slice(b"PK\x03\x04");
            for _ in 0..length / chunk.len() {
                if socket.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
        return;
    }
    let body = &raw[header_end + 4..header_end + 4 + length];
    let parsed_json = serde_json::from_slice::<Value>(body).unwrap_or_else(|_| json!({}));
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(body).into_owned().collect();

    let (status, content_type, response, location) = {
        let mut state = state.lock().unwrap();
        let json_response = |status, value: Value| {
            (
                status,
                "application/json",
                serde_json::to_vec(&value).unwrap(),
                None,
            )
        };
        match path {
            "/devicecode" => json_response(
                200,
                json!({
                    "device_code": "DEV-CODE",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "https://microsoft.com/link",
                    "expires_in": 900,
                    "interval": 1,
                }),
            ),
            "/token" if form.get("grant_type").map(String::as_str) == Some("refresh_token") => {
                state.refreshes += 1;
                if state.refresh_ok {
                    json_response(
                        200,
                        json!({
                            "access_token": "MSA-2",
                            "refresh_token": format!("REFRESH-{}", state.refreshes + 1),
                        }),
                    )
                } else {
                    json_response(400, json!({ "error_description": "revoked" }))
                }
            }
            "/token" => {
                state.polls += 1;
                if state.polls == 1 {
                    json_response(400, json!({ "error": "authorization_pending" }))
                } else {
                    json_response(
                        200,
                        json!({ "access_token": "MSA-1", "refresh_token": "REFRESH-1" }),
                    )
                }
            }
            "/xbl" if !state.xbl_ok => {
                json_response(500, json!({ "Message": "failed for token MSA-SECRET" }))
            }
            "/xbl" => json_response(
                200,
                json!({ "Token": "XBL", "DisplayClaims": { "xui": [{ "uhs": "USERHASH" }] } }),
            ),
            "/xsts" => json_response(200, json!({ "Token": "XSTS" })),
            "/mclogin" => {
                assert_eq!(parsed_json["identityToken"], "XBL3.0 x=USERHASH;XSTS");
                json_response(
                    200,
                    json!({ "access_token": "MC-TOKEN", "expires_in": 86400 }),
                )
            }
            "/profile" => {
                let skins = state
                    .skin_url
                    .as_ref()
                    .map(|url| {
                        vec![json!({
                            "state": "ACTIVE",
                            "variant": if state.skin_model.as_deref() == Some("slim") { "SLIM" } else { "CLASSIC" },
                            "url": url,
                        })]
                    })
                    .unwrap_or_default();
                json_response(
                    200,
                    json!({ "id": "00000000000000000000000000000000", "name": "SelfCheck", "skins": skins }),
                )
            }
            "/join" => {
                state.join = Some(parsed_json);
                (204, "application/json", Vec::new(), None)
            }
            "/certificates" => json_response(
                200,
                json!({
                    "keyPair": { "privateKey": "PRIVATE KEY", "publicKey": "PUBLIC KEY" },
                    "publicKeySignatureV2": "c2ln",
                    "expiresAt": "2099-01-01T00:00:00Z",
                    "refreshedAfter": "2098-01-01T00:00:00Z",
                }),
            ),
            "/sessionprofile/abcdef00000000000000000000000000" => {
                let properties = state
                    .skin_url
                    .as_ref()
                    .map(|url| {
                        let textures = json!({
                            "textures": { "SKIN": {
                                "url": url,
                                "metadata": { "model": state.skin_model.clone().unwrap_or_else(|| "classic".into()) },
                            }}
                        });
                        vec![json!({
                            "name": "textures",
                            "value": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&textures).unwrap()),
                        })]
                    })
                    .unwrap_or_default();
                json_response(200, json!({ "properties": properties }))
            }
            "/texture.png" => {
                state.texture_hits += 1;
                (200, "image/png", PNG.to_vec(), None)
            }
            "/pack.zip" => {
                state.pack_hits += 1;
                (200, "application/zip", ZIP.to_vec(), None)
            }
            "/redirect-pack" => (
                302,
                "text/plain",
                Vec::new(),
                Some(format!("{origin}/pack.zip")),
            ),
            "/redirect-private" => (
                302,
                "text/plain",
                Vec::new(),
                Some("http://169.254.169.254/latest/meta-data".into()),
            ),
            _ => json_response(404, json!({ "error": "nope" })),
        }
    };

    let reason = match status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let location = location
        .map(|value| format!("Location: {value}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{location}Connection: close\r\n\r\n",
        response.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(&response).await.unwrap();
}

#[tokio::test]
async fn large_pack_streams_above_64_mib_but_keeps_the_client_size_limit() {
    use sha1::{Digest, Sha1};
    let mock = Mock::start().await;
    let auth = mock.auth(true);
    let (status, pack) = auth
        .dispatch(
            "/auth/pack",
            &json!({"url": format!("{}/large-pack.zip", mock.origin)}),
        )
        .await;
    assert_eq!(status, 200, "{pack}");
    assert_eq!(pack["size"], 65 * 1024 * 1024);
    let mut file = auth
        .take_pack(pack["hash"].as_str().unwrap())
        .await
        .unwrap();
    let mut bytes = [0u8; 64 * 1024];
    let mut hash = Sha1::new();
    let mut size = 0;
    loop {
        let n = file.file.read(&mut bytes).await.unwrap();
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
        size += n;
    }
    assert_eq!(size, 65 * 1024 * 1024);
    assert_eq!(
        format!("{:x}", hash.finalize()),
        pack["hash"].as_str().unwrap()
    );
    let (status, pack) = auth
        .dispatch(
            "/auth/pack",
            &json!({"url": format!("{}/oversized-pack.zip", mock.origin)}),
        )
        .await;
    assert_eq!(status, 502);
    assert_eq!(pack["message"], "the resource pack is too large");
}

#[tokio::test]
async fn complete_auth_flow_runs_without_a_sidecar() {
    let mock = Mock::start().await;
    let auth = mock.auth(true);

    let (status, health) = auth.dispatch("/auth/health", &json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(health["contract"], 2);

    let (status, start) = auth.dispatch("/auth/device/start", &json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(start["userCode"], "ABCD-EFGH");
    let (_, pending) = auth
        .dispatch(
            "/auth/device/poll",
            &json!({ "deviceCode": start["deviceCode"] }),
        )
        .await;
    assert_eq!(pending["status"], "pending");
    let (status, done) = auth
        .dispatch(
            "/auth/device/poll",
            &json!({ "deviceCode": start["deviceCode"] }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(done["status"], "ok");
    let mut account = done["account"].clone();

    let refreshes = mock.state.lock().unwrap().refreshes;
    let (status, fresh) = auth
        .dispatch("/auth/session", &json!({ "account": account }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(fresh["refreshed"], false);
    assert_eq!(mock.state.lock().unwrap().refreshes, refreshes);

    account["mc"]["expiresAt"] = json!(0);
    let (status, refreshed) = auth
        .dispatch("/auth/session", &json!({ "account": account }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(refreshed["refreshed"], true);
    assert_ne!(refreshed["account"]["msa"]["refreshToken"], "REFRESH-1");
    account = refreshed["account"].clone();

    let private = RsaPrivateKey::new(&mut OsRng, 1024).unwrap();
    let public_der = private.to_public_key().to_public_key_der().unwrap();
    let verify = [1u8, 2, 3, 4];
    let (status, joined) = auth
        .dispatch(
            "/auth/join",
            &json!({
                "account": account,
                "serverId": "",
                "publicKey": base64::engine::general_purpose::STANDARD.encode(public_der.as_bytes()),
                "verifyToken": base64::engine::general_purpose::STANDARD.encode(verify),
            }),
        )
        .await;
    assert_eq!(status, 200, "{joined}");
    let secret = base64::engine::general_purpose::STANDARD
        .decode(joined["encryptedSharedSecret"].as_str().unwrap())
        .unwrap();
    assert_eq!(private.decrypt(Pkcs1v15Encrypt, &secret).unwrap().len(), 16);
    let encrypted_verify = base64::engine::general_purpose::STANDARD
        .decode(joined["encryptedVerifyToken"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        private.decrypt(Pkcs1v15Encrypt, &encrypted_verify).unwrap(),
        verify
    );
    assert_eq!(
        mock.state.lock().unwrap().join.as_ref().unwrap()["serverId"],
        joined["serverIdHash"]
    );

    let (status, certificates) = auth
        .dispatch("/auth/certificates", &json!({ "account": account }))
        .await;
    assert_eq!(status, 200);
    assert_eq!(certificates["privateKey"], "PRIVATE KEY");

    {
        let mut state = mock.state.lock().unwrap();
        state.skin_url = Some(format!("{}/texture.png", mock.origin));
        state.skin_model = Some("slim".into());
    }
    let (status, skin) = auth
        .dispatch("/auth/skin", &json!({ "account": account }))
        .await;
    assert_eq!(status, 200, "{skin}");
    assert_eq!(skin["model"], "slim");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(skin["skinPng"].as_str().unwrap())
            .unwrap(),
        PNG
    );
    let (status, other_skin) = auth
        .dispatch(
            "/auth/skin-uuid",
            &json!({ "uuid": "abcdef00000000000000000000000000" }),
        )
        .await;
    assert_eq!(status, 200, "{other_skin}");
    assert_eq!(other_skin["model"], "slim");

    let (status, pack) = auth
        .dispatch(
            "/auth/pack",
            &json!({ "url": format!("{}/redirect-pack", mock.origin) }),
        )
        .await;
    assert_eq!(status, 200, "{pack}");
    assert_eq!(pack["size"], ZIP.len());
    let hash = pack["hash"].as_str().unwrap();
    let mut staged = auth.take_pack(hash).await.unwrap();
    let mut bytes = Vec::new();
    staged.file.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, ZIP);
    drop(staged);
    assert_eq!(auth.take_pack(hash).await.unwrap_err().status, 404);
}

#[tokio::test]
async fn auth_boundaries_fail_closed() {
    let mock = Mock::start().await;
    let auth = mock.auth(false);
    let (_, done) = {
        let (_, start) = auth.dispatch("/auth/device/start", &json!({})).await;
        let _ = auth
            .dispatch(
                "/auth/device/poll",
                &json!({ "deviceCode": start["deviceCode"] }),
            )
            .await;
        auth.dispatch(
            "/auth/device/poll",
            &json!({ "deviceCode": start["deviceCode"] }),
        )
        .await
    };
    let account = done["account"].clone();
    {
        let mut state = mock.state.lock().unwrap();
        state.skin_url = Some(format!("{}/texture.png", mock.origin));
    }
    let (status, body) = auth
        .dispatch("/auth/skin", &json!({ "account": account }))
        .await;
    assert_eq!(status, 502);
    assert_eq!(body["error"], "skin_rejected");
    assert_eq!(mock.state.lock().unwrap().texture_hits, 0);

    let (status, body) = auth
        .dispatch(
            "/auth/pack",
            &json!({ "url": format!("{}/pack.zip", mock.origin) }),
        )
        .await;
    assert_eq!(status, 502);
    assert_eq!(body["error"], "pack_rejected");
    assert_eq!(mock.state.lock().unwrap().pack_hits, 0);

    let trusted = mock.auth(true);
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        trusted.dispatch(
            "/auth/pack",
            &json!({ "url": format!("{}/redirect-private", mock.origin) }),
        ),
    )
    .await
    .expect("private redirect was followed instead of rejected");
    assert_eq!(status, 502);
    assert_eq!(body["error"], "pack_rejected");
    assert_eq!(mock.state.lock().unwrap().pack_hits, 0);

    let (status, body) = auth
        .dispatch("/auth/pack", &json!({ "url": "file:///etc/passwd" }))
        .await;
    assert_eq!(status, 502);
    assert_eq!(body["error"], "pack_rejected");

    mock.state.lock().unwrap().refresh_ok = false;
    let mut expired = done["account"].clone();
    expired["mc"]["expiresAt"] = json!(0);
    let (status, body) = auth
        .dispatch("/auth/session", &json!({ "account": expired }))
        .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "reauth_required");

    {
        let mut state = mock.state.lock().unwrap();
        state.refresh_ok = true;
        state.xbl_ok = false;
    }
    let mut expired = done["account"].clone();
    expired["mc"]["expiresAt"] = json!(0);
    let (status, body) = auth
        .dispatch("/auth/session", &json!({ "account": expired }))
        .await;
    assert_eq!(status, 502);
    assert!(!body.to_string().contains("MSA-SECRET"));

    let (status, body) = auth
        .dispatch(
            "/auth/join",
            &json!({ "account": done["account"], "serverId": "", "publicKey": "bm90LWEtS2V5" }),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "bad_request");
}

async fn post_relay(addr: std::net::SocketAddr, path: &str, body: &Value) -> (u16, Vec<u8>) {
    post_relay_headers(addr, path, body, "").await
}

async fn post_relay_headers(
    addr: std::net::SocketAddr,
    path: &str,
    body: &Value,
    headers: &str,
) -> (u16, Vec<u8>) {
    let encoded = serde_json::to_vec(body).unwrap();
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: relay\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                encoded.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(&encoded).await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let status = String::from_utf8_lossy(&response[..split])
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, response[split + 4..].to_vec())
}

#[tokio::test]
async fn pack_http_route_streams_once_from_the_rust_process() {
    let mock = Mock::start().await;
    let auth = Arc::new(mock.auth(true));
    let mut config = vex::Config::default();
    config.bind = "127.0.0.1:0".parse().unwrap();
    config.lan_enabled = false;
    config.auth = auth;
    let relay = vex::run(config).await.unwrap();

    let (status, body) = post_relay(
        relay,
        "/auth/pack",
        &json!({ "url": format!("{}/redirect-pack", mock.origin) }),
    )
    .await;
    assert_eq!(status, 200);
    let staged: Value = serde_json::from_slice(&body).unwrap();
    let hash = staged["hash"].as_str().unwrap();

    let (status, body) = post_relay(relay, "/auth/pack-data", &json!({ "hash": hash })).await;
    assert_eq!(status, 200);
    assert_eq!(body, ZIP);

    let (status, body) = post_relay(relay, "/auth/pack-data", &json!({ "hash": hash })).await;
    assert_eq!(status, 404);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "pack_expired"
    );
}

#[tokio::test]
async fn asset_http_route_validates_content_address_before_fetching() {
    let mut config = vex::Config::default();
    config.bind = "127.0.0.1:0".parse().unwrap();
    config.lan_enabled = false;
    config.hosting = false;
    let relay = vex::run(config).await.unwrap();
    for body in [
        json!({"hash": "../../private", "size": 1}),
        json!({"hash": "A".repeat(40), "size": 1}),
        json!({"hash": "a".repeat(40), "size": 0}),
        json!({"hash": "a".repeat(40), "size": 16 * 1024 * 1024 + 1}),
        json!({"hash": "a".repeat(40), "size": 1.5}),
    ] {
        let (status, bytes) = post_relay(relay, "/auth/asset", &body).await;
        assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "bad_request"
        );
    }
}

#[tokio::test]
async fn asset_http_route_enforces_origin_and_relay_token() {
    let mut config = vex::Config::default();
    config.bind = "127.0.0.1:0".parse().unwrap();
    config.lan_enabled = false;
    config.hosting = false;
    config.allow_origin = "https://allowed.invalid".into();
    config.token = Some("synthetic-relay-key".into());
    let relay = vex::run(config).await.unwrap();
    for (path, headers, expected) in [
        (
            "/auth/asset?token=synthetic-relay-key",
            "Origin: https://blocked.invalid\r\n",
            403,
        ),
        ("/auth/asset", "Origin: https://allowed.invalid\r\n", 401),
        (
            "/auth/asset?token=wrong",
            "Origin: https://allowed.invalid\r\n",
            401,
        ),
        (
            "/auth/asset?token=synthetic-relay-key",
            "Origin: https://allowed.invalid\r\n",
            400,
        ),
        (
            "/auth/asset",
            "Origin: https://allowed.invalid\r\nX-Relay-Key: synthetic-relay-key\r\n",
            400,
        ),
    ] {
        assert_eq!(
            post_relay_headers(relay, path, &json!({}), headers).await.0,
            expected
        );
    }
}
