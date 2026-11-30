pub mod auth;
pub mod auth_ws;
pub mod crypto;
pub mod lan;
#[cfg(feature = "webrtc")]
pub mod rtc;
pub mod wisp;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
#[cfg(feature = "webrtc")]
use webrtc::peer_connection::{RTCIceServer, RTCSessionDescription};

use crate::auth::AuthService;

pub const ENV_TEMPLATE: &str = include_str!("../.env.example");

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_PROTOCOL: &str = "socket-v1";
const MAX_HEAD: usize = 8 * 1024;
const MAX_AUTH_BODY: usize = 1024 * 1024;
const WS_MAX_MESSAGE: usize = 2 * 1024 * 1024;
const WS_MAX_FRAME: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub unix: Option<PathBuf>,
    pub allow_hosts: Arc<Vec<String>>,
    pub allow_origin: String,
    pub lan_enabled: bool,
    pub lan_prefix: u8,
    pub lan_ifaces: Vec<Ipv4Addr>,
    pub public_ip: Option<IpAddr>,
    pub auth: Arc<AuthService>,
    pub hosting: bool,
    pub token: Option<String>,
    pub trust_proxy: bool,
    pub node_key: Arc<crypto::NodeKey>,
    #[cfg(feature = "webrtc")]
    pub rtc_ice_servers: Arc<Vec<RTCIceServer>>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: "127.0.0.1:8080".parse().unwrap(),
            unix: None,
            allow_hosts: Arc::new(vec![]),
            allow_origin: "*".into(),
            lan_enabled: true,
            lan_prefix: 24,
            lan_ifaces: vec![],
            public_ip: None,
            auth: Arc::new(AuthService::default()),
            hosting: true,
            token: None,
            trust_proxy: false,
            node_key: Arc::new(crypto::NodeKey::generate()),
            #[cfg(feature = "webrtc")]
            rtc_ice_servers: Arc::new(Vec::new()),
        }
    }
}

impl Config {
    pub fn from_env() -> Config {
        Self::try_from_env().unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn try_from_env() -> Result<Config, String> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    pub fn load(env_file: Option<&Path>) -> Result<(Config, Option<PathBuf>), String> {
        let (file_vars, loaded_from) = match env_file {
            Some(path) => {
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read config file '{}': {e}", path.display()))?;
                (parse_env_file(&raw)?, Some(path.to_path_buf()))
            }
            None => {
                let default_path = Path::new(".env");
                if default_path.is_file() {
                    let raw = std::fs::read_to_string(default_path)
                        .map_err(|e| format!("cannot read '.env': {e}"))?;
                    (parse_env_file(&raw)?, Some(default_path.to_path_buf()))
                } else {
                    (HashMap::new(), None)
                }
            }
        };
        let cfg = Self::from_vars(|name| {
            std::env::var(name)
                .ok()
                .or_else(|| file_vars.get(name).cloned())
        })?;
        Ok((cfg, loaded_from))
    }

    pub fn from_vars<F>(mut get: F) -> Result<Config, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut c = Config::default();
        let mut bind_set = false;
        if let Some(v) = get("BIND") {
            let (unix, bind) = parse_bind(&v)?;
            if unix.is_some() {
                c.unix = unix;
                bind_set = true;
            } else if let Some(addr) = bind {
                c.unix = None;
                c.bind = addr;
                bind_set = true;
            }
        }
        if !bind_set {
            if let Some(v) = get("PORT") {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    let port = trimmed
                        .parse::<u16>()
                        .map_err(|_| format!("invalid PORT '{trimmed}': expected 0..=65535"))?;
                    c.bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
                }
            }
        }
        if let Some(v) = get("TRUST_PROXY") {
            c.trust_proxy = parse_bool("TRUST_PROXY", &v)?;
        }
        if let Some(v) = get("WISP_ALLOW") {
            c.allow_hosts = Arc::new(csv(&v));
        }
        if let Some(v) = get("ALLOW_ORIGIN") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                c.allow_origin = trimmed.to_string();
            }
        }
        if let Some(v) = get("LAN_PREFIX") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                let prefix = trimmed
                    .parse::<u8>()
                    .map_err(|_| format!("invalid LAN_PREFIX '{trimmed}': expected 0..=32"))?;
                if prefix > 32 {
                    return Err(format!("invalid LAN_PREFIX '{trimmed}': expected 0..=32"));
                }
                c.lan_prefix = prefix;
            }
        }
        if let Some(v) = get("LAN_IFACES") {
            let mut ifaces = Vec::new();
            for item in csv(&v) {
                let ip = item
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("invalid IPv4 address '{item}' in LAN_IFACES"))?;
                ifaces.push(ip);
            }
            c.lan_ifaces = ifaces;
        }
        if let Some(v) = get("PUBLIC_IP") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                c.public_ip = Some(
                    trimmed
                        .parse::<IpAddr>()
                        .map_err(|_| format!("invalid PUBLIC_IP '{trimmed}': expected an IPv4 or IPv6 address"))?,
                );
            }
        }
        if let Some(v) = get("LAN_DISABLE") {
            if parse_bool("LAN_DISABLE", &v)? {
                c.lan_enabled = false;
            }
        }
        if let Some(v) = get("HOST_DISABLE") {
            if parse_bool("HOST_DISABLE", &v)? {
                c.hosting = false;
            }
        }
        if let Some(v) = get("RELAY_TOKEN") {
            c.token = if v.is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get("NODE_KEY") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                c.node_key = Arc::new(crypto::NodeKey::load(trimmed)?);
            }
        }
        #[cfg(feature = "webrtc")]
        if let Some(v) = get("RTC_ICE_SERVERS") {
            c.rtc_ice_servers = Arc::new(parse_ice_servers(&v)?);
        }
        let msa_client_id = get("MSA_CLIENT_ID").filter(|v| !v.trim().is_empty());
        let msa_scope = get("MSA_SCOPE").filter(|v| !v.trim().is_empty());
        if msa_client_id.is_some() || msa_scope.is_some() {
            c.auth = Arc::new(AuthService::default().with_msa(msa_client_id, msa_scope));
        }
        Ok(c)
    }
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn parse_bind(value: &str) -> Result<(Option<PathBuf>, Option<SocketAddr>), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }
    if let Some(unix) = trimmed.strip_prefix("unix:") {
        if unix.is_empty() {
            return Err("invalid BIND 'unix:': Unix socket path cannot be empty".into());
        }
        return Ok((Some(PathBuf::from(unix)), None));
    }
    if trimmed.starts_with('/') {
        return Ok((Some(PathBuf::from(trimmed)), None));
    }
    if let Ok(port) = trimmed.parse::<u16>() {
        return Ok((None, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))));
    }
    if let Some(port_str) = trimmed.strip_prefix(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((None, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))));
        }
    }
    if let Some(port_str) = trimmed.strip_prefix("localhost:") {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok((None, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))));
        }
    }
    trimmed
        .parse::<SocketAddr>()
        .map(|addr| (None, Some(addr)))
        .map_err(|_| {
            format!("invalid BIND '{value}': expected host:port, :port, localhost:port, or a Unix socket path")
        })
}

pub fn parse_bool(name: &str, value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "off" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        _ => Err(format!(
            "invalid {name} '{value}': expected true/false or 1/0"
        )),
    }
}

#[cfg(feature = "webrtc")]
pub fn parse_ice_servers(value: &str) -> Result<Vec<RTCIceServer>, String> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum UrlsField {
        One(String),
        Many(Vec<String>),
    }

    #[derive(serde::Deserialize)]
    struct IceServerInput {
        urls: UrlsField,
        #[serde(default)]
        username: String,
        #[serde(default)]
        credential: String,
    }

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<IceServerInput> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid RTC_ICE_SERVERS JSON: {e}"))?;
        return Ok(parsed
            .into_iter()
            .map(|entry| RTCIceServer {
                urls: match entry.urls {
                    UrlsField::One(u) => vec![u],
                    UrlsField::Many(us) => us,
                },
                username: entry.username,
                credential: entry.credential,
            })
            .collect());
    }
    let urls: Vec<String> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if urls.is_empty() {
        return Ok(Vec::new());
    }
    for url in &urls {
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("stun:")
            || lower.starts_with("stuns:")
            || lower.starts_with("turn:")
            || lower.starts_with("turns:"))
        {
            return Err(format!(
                "invalid ICE server URL '{url}': expected stun:, stuns:, turn:, or turns: URL (or a JSON array)"
            ));
        }
    }
    Ok(vec![RTCIceServer {
        urls,
        username: String::new(),
        credential: String::new(),
    }])
}

pub fn parse_env_file(contents: &str) -> Result<HashMap<String, String>, String> {
    let mut vars = HashMap::new();
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "invalid syntax in config file on line {line_no}: expected KEY=VALUE"
            ));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(format!(
                "invalid syntax in config file on line {line_no}: empty key"
            ));
        }
        let val = parse_env_value(raw_val.trim_start(), line_no)?;
        vars.insert(key.to_string(), val);
    }
    Ok(vars)
}

fn parse_env_value(raw: &str, line_no: usize) -> Result<String, String> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    let trailing = chars.as_str().trim();
                    if !trailing.is_empty() && !trailing.starts_with('#') {
                        return Err(format!(
                            "unexpected trailing text in config file on line {line_no}"
                        ));
                    }
                    return Ok(out);
                }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(format!(
                            "unterminated escape sequence in config file on line {line_no}"
                        ));
                    }
                },
                other => out.push(other),
            }
        }
        return Err(format!(
            "unterminated double-quoted value in config file on line {line_no}"
        ));
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some((inner, trailing)) = rest.split_once('\'') else {
            return Err(format!(
                "unterminated single-quoted value in config file on line {line_no}"
            ));
        };
        let trailing = trailing.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(format!(
                "unexpected trailing text in config file on line {line_no}"
            ));
        }
        return Ok(inner.to_string());
    }
    let mut prev_ws = false;
    let mut end = raw.len();
    for (idx, c) in raw.char_indices() {
        if c == '#' && prev_ws {
            end = idx;
            break;
        }
        prev_ws = c.is_whitespace();
    }
    Ok(raw[..end].trim_end().to_string())
}

pub fn csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub async fn run(cfg: Config) -> std::io::Result<SocketAddr> {
    let registry = Arc::new(lan::Registry::default());
    if cfg.lan_enabled {
        let r = registry.clone();
        let ifaces = cfg.lan_ifaces.clone();
        tokio::spawn(async move {
            if let Err(e) = lan::listen(r, ifaces).await {
                eprintln!("lan: discovery disabled ({e})");
            }
        });
    }

    #[cfg(not(unix))]
    if cfg.unix.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix socket listeners are only supported on Unix systems",
        ));
    }

    #[cfg(unix)]
    if let Some(path) = cfg.unix.clone() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660));
        }
        let reported = cfg.bind;
        let cfg_u = cfg.clone();
        let registry_u = registry.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _peer)) = listener.accept().await else {
                    continue;
                };
                let cfg = cfg_u.clone();
                let registry = registry_u.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(sock, true, None, cfg, registry).await {
                        let _ = e;
                    }
                });
            }
        });
        return Ok(reported);
    }

    let listener = TcpListener::bind(cfg.bind).await?;
    let local = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((sock, peer)) = listener.accept().await else {
                continue;
            };
            let cfg = cfg.clone();
            let registry = registry.clone();
            tokio::spawn(async move {
                if let Err(e) = handle(
                    sock,
                    peer.ip().is_loopback(),
                    Some(peer.ip()),
                    cfg,
                    registry,
                )
                .await
                {
                    let _ = e;
                }
            });
        }
    });
    Ok(local)
}

struct Head {
    method: String,
    path: String,
    raw: String,
    leftover: Vec<u8>,
}

async fn read_head<S: AsyncRead + Unpin>(sock: &mut S) -> std::io::Result<Head> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = sock.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::other("closed before request head"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            let raw = String::from_utf8_lossy(&buf[..end + 4]).into_owned();
            let mut parts = raw.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            return Ok(Head {
                method,
                path,
                raw,
                leftover: buf[end + 4..].to_vec(),
            });
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::Error::other("request head too large"));
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let name = name.to_ascii_lowercase();
    raw.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().to_ascii_lowercase() == name).then(|| v.trim())
    })
}

pub fn websocket_origin_allowed(configured: &str, origin: Option<&str>) -> bool {
    let configured = configured.trim();
    if configured == "*" {
        return true;
    }
    let Some(origin) = origin else { return false };
    configured
        .split(',')
        .map(str::trim)
        .any(|allowed| !allowed.is_empty() && allowed == origin)
}

fn query_token(query: &str) -> Result<Option<Vec<u8>>, ()> {
    let mut found = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key.as_bytes())? == b"token" {
            if found.is_some() {
                return Err(());
            }
            found = Some(percent_decode(value.as_bytes())?);
        }
    }
    Ok(found)
}

fn percent_decode(input: &[u8]) -> Result<Vec<u8>, ()> {
    let mut output = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'%' {
            output.push(input[i]);
            i += 1;
            continue;
        }
        if i + 2 >= input.len() {
            return Err(());
        }
        let hi = (input[i + 1] as char).to_digit(16).ok_or(())? as u8;
        let lo = (input[i + 2] as char).to_digit(16).ok_or(())? as u8;
        output.push((hi << 4) | lo);
        i += 3;
    }
    Ok(output)
}

fn secret_eq(given: &[u8], expected: &[u8]) -> bool {
    if given.len() != expected.len() {
        return false;
    }
    given
        .iter()
        .zip(expected)
        .fold(0u8, |different, (given, expected)| {
            different | (given ^ expected)
        })
        == 0
}

fn token_matches(query: &str, expected: &str) -> bool {
    let Ok(Some(given)) = query_token(query) else {
        return false;
    };
    secret_eq(&given, expected.as_bytes())
}

fn relay_authorized(query: &str, raw_headers: &str, expected: &str) -> bool {
    if token_matches(query, expected) {
        return true;
    }
    let Some(given) = header(raw_headers, "x-relay-key") else {
        return false;
    };
    secret_eq(given.as_bytes(), expected.as_bytes())
}

fn websocket_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(WS_MAX_MESSAGE),
        max_frame_size: Some(WS_MAX_FRAME),
        write_buffer_size: 8 * 1024,
        max_write_buffer_size: 256 * 1024,
        ..WebSocketConfig::default()
    }
}

fn socket_protocol_requested(raw_headers: &str) -> bool {
    header(raw_headers, "sec-websocket-protocol") == Some(WS_PROTOCOL)
}

#[cfg(feature = "webrtc")]
fn rtc_protocol_requested(raw_headers: &str) -> bool {
    header(raw_headers, "x-socket-protocol") == Some(WS_PROTOCOL)
}

fn client_ip(raw_headers: &str, peer: Option<IpAddr>, trust_forwarded: bool) -> IpAddr {
    trust_forwarded
        .then(|| header(raw_headers, "x-forwarded-for"))
        .flatten()
        .and_then(|value| value.split(',').next())
        .and_then(|value| value.trim().parse().ok())
        .or(peer)
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn websocket_tls_ok(local: bool, trust_proxy: bool, raw_headers: &str) -> bool {
    if local {
        return true;
    }
    if !trust_proxy {
        return false;
    }
    match header(raw_headers, "x-forwarded-proto")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
    {
        Some(proto)
            if proto.eq_ignore_ascii_case("http") || proto.eq_ignore_ascii_case("ws") =>
        {
            false
        }
        _ => true,
    }
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut sock: S,
    local: bool,
    peer: Option<IpAddr>,
    mut cfg: Config,
    registry: Arc<lan::Registry>,
) -> std::io::Result<()> {
    let head = read_head(&mut sock).await?;
    let trust_forwarded = local || cfg.trust_proxy;
    let request_origin = header(&head.raw, "origin");
    let origin_allowed = websocket_origin_allowed(&cfg.allow_origin, request_origin);
    cfg.allow_origin = match (origin_allowed, request_origin) {
        (true, Some(origin)) => origin.to_owned(),
        (true, None) => "*".into(),
        (false, _) => "null".into(),
    };
    let (path, query) = match head.path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (head.path.clone(), String::new()),
    };

    let upgrading = header(&head.raw, "upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if upgrading && path == "/socket/" {
        if !websocket_tls_ok(local, cfg.trust_proxy, &head.raw) {
            return respond(&mut sock, 400, "text/plain", b"wss required", &cfg).await;
        }
        if !origin_allowed {
            return respond(&mut sock, 403, "text/plain", b"origin not allowed", &cfg).await;
        }
        if !socket_protocol_requested(&head.raw) {
            return respond(
                &mut sock,
                400,
                "text/plain",
                b"socket-v1 websocket protocol required",
                &cfg,
            )
            .await;
        }
        if let Some(expected) = &cfg.token {
            if !relay_authorized(&query, &head.raw, expected) {
                return respond(&mut sock, 401, "text/plain", b"bad relay token", &cfg).await;
            }
        }
        let Some(key) = header(&head.raw, "sec-websocket-key") else {
            return respond(&mut sock, 400, "text/plain", b"missing key", &cfg).await;
        };
        let mut h = Sha1::new();
        h.update(key.as_bytes());
        h.update(WS_GUID.as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(h.finalize());
        if !head.leftover.is_empty() {
            return respond(&mut sock, 400, "text/plain", b"data before handshake", &cfg).await;
        }
        sock.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {WS_PROTOCOL}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
        let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            sock,
            Role::Server,
            Some(websocket_config()),
        )
        .await;
        wisp::serve(
            ws,
            wisp::Options {
                allow_hosts: cfg.allow_hosts.clone(),
                hosting: cfg.hosting,
                auth: cfg.auth.clone(),
                lan: registry.clone(),
                peer: client_ip(&head.raw, peer, trust_forwarded),
                lan_prefix: cfg.lan_prefix,
                public_ip: cfg.public_ip,
            },
        )
        .await;
        return Ok(());
    }

    if head.method == "OPTIONS" {
        return respond(&mut sock, 204, "text/plain", b"", &cfg).await;
    }

    if head.method == "POST" && path == "/encrypted" {
        if !origin_allowed {
            return respond(&mut sock, 403, "text/plain", b"origin not allowed", &cfg).await;
        }
        let body = match read_json_body(&mut sock, &head, crypto::MAX_ENCRYPTED_BODY).await {
            Ok(body) => body,
            Err(message) => {
                let body = serde_json::json!({ "error": "bad_request", "message": message });
                return respond(
                    &mut sock,
                    400,
                    "application/json",
                    body.to_string().as_bytes(),
                    &cfg,
                )
                .await;
            }
        };
        let opened = match cfg.node_key.open_request(&body) {
            Ok(opened) => opened,
            Err(err) => {
                return respond(
                    &mut sock,
                    err.status(),
                    "application/json",
                    err.body().to_string().as_bytes(),
                    &cfg,
                )
                .await;
            }
        };
        let client = client_ip(&head.raw, peer, trust_forwarded);
        let outer_auth = cfg
            .token
            .as_deref()
            .is_none_or(|expected| relay_authorized(&query, &head.raw, expected));
        let (status, ctype, res_body) = dispatch_encrypted(
            opened.request,
            &cfg,
            &registry,
            client,
            outer_auth,
        )
        .await;
        return match opened.sealer.seal(status, &ctype, &res_body) {
            Ok(sealed) => respond_encrypted(&mut sock, &sealed, &cfg).await,
            Err(message) => {
                let body = serde_json::json!({ "error": "encryption_failed", "message": message });
                respond(
                    &mut sock,
                    500,
                    "application/json",
                    body.to_string().as_bytes(),
                    &cfg,
                )
                .await
            }
        };
    }

    #[cfg(feature = "webrtc")]
    if head.method == "POST" && path == "/rtc/offer" {
        if !origin_allowed {
            return respond(&mut sock, 403, "text/plain", b"origin not allowed", &cfg).await;
        }
        if !rtc_protocol_requested(&head.raw) {
            return respond(
                &mut sock,
                400,
                "text/plain",
                b"socket-v1 protocol header required",
                &cfg,
            )
            .await;
        }
        if let Some(expected) = &cfg.token {
            if !relay_authorized(&query, &head.raw, expected) {
                return respond(&mut sock, 401, "text/plain", b"bad relay token", &cfg).await;
            }
        }
        let body = match read_json_body(&mut sock, &head, MAX_AUTH_BODY).await {
            Ok(body) => body,
            Err(message) => {
                let body = serde_json::json!({ "error": "bad_request", "message": message });
                return respond(
                    &mut sock,
                    400,
                    "application/json",
                    body.to_string().as_bytes(),
                    &cfg,
                )
                .await;
            }
        };
        let offer: RTCSessionDescription = match serde_json::from_value(body) {
            Ok(offer) => offer,
            Err(_) => {
                return respond(&mut sock, 400, "text/plain", b"invalid WebRTC offer", &cfg).await
            }
        };
        let answer = rtc::answer(
            offer,
            wisp::Options {
                allow_hosts: cfg.allow_hosts.clone(),
                hosting: cfg.hosting,
                auth: cfg.auth.clone(),
                lan: registry.clone(),
                peer: client_ip(&head.raw, peer, trust_forwarded),
                lan_prefix: cfg.lan_prefix,
                public_ip: cfg.public_ip,
            },
            cfg.rtc_ice_servers.as_ref().clone(),
        )
        .await;
        return match answer {
            Ok(answer) => {
                let body = serde_json::to_vec(&answer).unwrap_or_default();
                respond(&mut sock, 200, "application/json", &body, &cfg).await
            }
            Err(message) => respond(&mut sock, 400, "text/plain", message.as_bytes(), &cfg).await,
        };
    }

    if head.method == "POST"
        && matches!(
            path.as_str(),
            "/auth/pack" | "/auth/pack-data" | "/auth/asset"
        )
    {
        let received = if path == "/auth/asset" {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                read_json_body(&mut sock, &head, 1024),
            )
            .await
            {
                Ok(body) => body,
                Err(_) => {
                    return respond(
                        &mut sock,
                        408,
                        "application/json",
                        br#"{"error":"body_timeout","message":"asset request body timed out"}"#,
                        &cfg,
                    )
                    .await
                }
            }
        } else {
            read_json_body(&mut sock, &head, MAX_AUTH_BODY).await
        };
        let body = match received {
            Ok(body) => body,
            Err(message) => {
                let body = serde_json::json!({ "error": "bad_request", "message": message });
                return respond(
                    &mut sock,
                    400,
                    "application/json",
                    body.to_string().as_bytes(),
                    &cfg,
                )
                .await;
            }
        };
        if path == "/auth/asset" {
            if !origin_allowed {
                return respond(&mut sock, 403, "text/plain", b"origin not allowed", &cfg).await;
            }
            if let Some(expected) = &cfg.token {
                if !relay_authorized(&query, &head.raw, expected) {
                    return respond(&mut sock, 401, "text/plain", b"bad relay token", &cfg).await;
                }
            }
            return match cfg.auth.asset(&body).await {
                Ok(asset) => respond_asset(&mut sock, asset, &cfg).await,
                Err(error) => {
                    respond(
                        &mut sock,
                        error.status,
                        "application/json",
                        error.body().to_string().as_bytes(),
                        &cfg,
                    )
                    .await
                }
            };
        }
        if path == "/auth/pack" {
            let (status, body) = cfg.auth.dispatch(&path, &body).await;
            return respond(
                &mut sock,
                status,
                "application/json",
                body.to_string().as_bytes(),
                &cfg,
            )
            .await;
        }
        let hash = body
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        return match cfg.auth.take_pack(hash).await {
            Ok(pack) => respond_pack(&mut sock, pack, &cfg).await,
            Err(error) => {
                respond(
                    &mut sock,
                    error.status,
                    "application/json",
                    error.body().to_string().as_bytes(),
                    &cfg,
                )
                .await
            }
        };
    }

    match path.as_str() {
        "/" | "/health" => {
            let body = health_body(&registry, &cfg);
            respond(&mut sock, 200, "application/json", body.as_bytes(), &cfg).await
        }
        "/identity" => {
            let body = cfg.node_key.identity_json().to_string();
            respond_no_store(&mut sock, 200, "application/json", body.as_bytes(), &cfg).await
        }
        "/lan" => {
            let ip = client_ip(&head.raw, peer, trust_forwarded);
            let body = lan_body(&registry, ip, &cfg);
            respond(&mut sock, 200, "application/json", body.as_bytes(), &cfg).await
        }
        _ => respond(&mut sock, 404, "text/plain", b"not found", &cfg).await,
    }
}

fn health_body(registry: &lan::Registry, cfg: &Config) -> String {
    let body = format!(
        r#"{{"ok":true,"version":"{}","lan":{},"lanEnabled":{},"socket":"v1","hosting":{},"fingerprint":{}}}"#,
        env!("CARGO_PKG_VERSION"),
        registry.len(),
        cfg.lan_enabled,
        cfg.hosting,
        json_string(cfg.node_key.fingerprint())
    );
    #[cfg(feature = "webrtc")]
    let body = body.replacen("\"socket\":\"v1\"", "\"socket\":\"v1\",\"webrtc\":\"v1\"", 1);
    body
}

fn lan_body(registry: &lan::Registry, ip: IpAddr, cfg: &Config) -> String {
    let entries = registry.visible_to(ip, cfg.lan_prefix, cfg.public_ip);
    let items: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                r#"{{"name":{},"host":"{}","port":{}}}"#,
                json_string(&e.name),
                e.addr,
                e.port
            )
        })
        .collect();
    format!(r#"{{"servers":[{}]}}"#, items.join(","))
}

async fn dispatch_encrypted(
    inner: crypto::InnerRequest,
    cfg: &Config,
    registry: &Arc<lan::Registry>,
    client: IpAddr,
    outer_auth: bool,
) -> (u16, String, Vec<u8>) {
    let (inner_path, inner_query) = match inner.path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (inner.path.clone(), String::new()),
    };

    let authorized = outer_auth
        || cfg.token.as_deref().is_none_or(|expected| {
            token_matches(&inner_query, expected)
                || inner
                    .header("x-relay-key")
                    .is_some_and(|given| secret_eq(given.as_bytes(), expected.as_bytes()))
        });

    if inner.method == "GET" {
        return match inner_path.as_str() {
            "/" | "/health" => (
                200,
                "application/json".into(),
                health_body(registry, cfg).into_bytes(),
            ),
            "/identity" => (
                200,
                "application/json".into(),
                cfg.node_key.identity_json().to_string().into_bytes(),
            ),
            "/lan" => (
                200,
                "application/json".into(),
                lan_body(registry, client, cfg).into_bytes(),
            ),
            _ => (404, "text/plain".into(), b"not found".to_vec()),
        };
    }

    if inner.method != "POST" {
        return (404, "text/plain".into(), b"not found".to_vec());
    }

    #[cfg(feature = "webrtc")]
    if inner_path == "/rtc/offer" {
        if inner.header("x-socket-protocol") != Some(WS_PROTOCOL) {
            return (
                400,
                "text/plain".into(),
                b"socket-v1 protocol header required".to_vec(),
            );
        }
        if !authorized {
            return (401, "text/plain".into(), b"bad relay token".to_vec());
        }
        let offer: RTCSessionDescription = match serde_json::from_value(inner.body) {
            Ok(offer) => offer,
            Err(_) => return (400, "text/plain".into(), b"invalid WebRTC offer".to_vec()),
        };
        let answer = rtc::answer(
            offer,
            wisp::Options {
                allow_hosts: cfg.allow_hosts.clone(),
                hosting: cfg.hosting,
                auth: cfg.auth.clone(),
                lan: registry.clone(),
                peer: client,
                lan_prefix: cfg.lan_prefix,
                public_ip: cfg.public_ip,
            },
            cfg.rtc_ice_servers.as_ref().clone(),
        )
        .await;
        return match answer {
            Ok(answer) => (
                200,
                "application/json".into(),
                serde_json::to_vec(&answer).unwrap_or_default(),
            ),
            Err(message) => (400, "text/plain".into(), message.into_bytes()),
        };
    }

    if inner_path == "/auth/asset" {
        if !authorized {
            return (401, "text/plain".into(), b"bad relay token".to_vec());
        }
        return match cfg.auth.asset(&inner.body).await {
            Ok(asset) => (200, "application/octet-stream".into(), asset.bytes),
            Err(error) => (
                error.status,
                "application/json".into(),
                error.body().to_string().into_bytes(),
            ),
        };
    }

    if inner_path == "/auth/pack-data" {
        if !authorized {
            return (401, "text/plain".into(), b"bad relay token".to_vec());
        }
        let hash = inner
            .body
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        return match cfg.auth.take_pack(hash).await {
            Ok(mut pack) => {
                if pack.size > crypto::MAX_ENCRYPTED_RESPONSE {
                    let body = serde_json::json!({
                        "error": "pack_too_large",
                        "message": "pack exceeds encrypted single-shot response limit; use /auth/pack-data directly"
                    });
                    return (413, "application/json".into(), body.to_string().into_bytes());
                }
                let mut bytes = Vec::with_capacity(pack.size);
                if pack.file.read_to_end(&mut bytes).await.is_err() {
                    let body = serde_json::json!({
                        "error": "pack_failed",
                        "message": "failed to read staged pack"
                    });
                    return (500, "application/json".into(), body.to_string().into_bytes());
                }
                (200, "application/zip".into(), bytes)
            }
            Err(error) => (
                error.status,
                "application/json".into(),
                error.body().to_string().into_bytes(),
            ),
        };
    }

    if matches!(
        inner_path.as_str(),
        "/auth/pack"
            | "/auth/device/start"
            | "/auth/device/poll"
            | "/auth/session"
            | "/auth/join"
            | "/auth/certificates"
            | "/auth/skin"
            | "/auth/skin-uuid"
            | "/auth/health"
    ) {
        if !authorized {
            return (401, "text/plain".into(), b"bad relay token".to_vec());
        }
        let (status, body) = cfg.auth.dispatch(&inner_path, &inner.body).await;
        return (status, "application/json".into(), body.to_string().into_bytes());
    }

    (404, "text/plain".into(), b"not found".to_vec())
}

async fn read_json_body<S: AsyncRead + Unpin>(
    sock: &mut S,
    head: &Head,
    limit: usize,
) -> Result<serde_json::Value, String> {
    let length = header(&head.raw, "content-length")
        .ok_or_else(|| "content-length is required".to_string())?
        .parse::<usize>()
        .map_err(|_| "content-length is invalid".to_string())?;
    if length > limit {
        return Err("request body is too large".into());
    }
    let mut body = head.leftover[..head.leftover.len().min(length)].to_vec();
    let mut chunk = [0u8; 8192];
    while body.len() < length {
        let need = (length - body.len()).min(chunk.len());
        let read = sock
            .read(&mut chunk[..need])
            .await
            .map_err(|_| "request body could not be read".to_string())?;
        if read == 0 {
            return Err("request body ended early".into());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    serde_json::from_slice(&body).map_err(|_| "body is not JSON".into())
}

async fn respond_asset<S: AsyncWrite + Unpin>(
    sock: &mut S,
    asset: auth::AssetDownload,
    cfg: &Config,
) -> std::io::Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        respond(sock, 200, "application/octet-stream", &asset.bytes, cfg),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "asset response timed out",
        ))
    })
}

async fn respond_pack<S: AsyncWrite + Unpin>(
    sock: &mut S,
    mut pack: auth::PackFile,
    cfg: &Config,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Headers: content-type,x-socket-protocol,x-relay-key\r\n\
         Access-Control-Allow-Methods: GET,POST,OPTIONS\r\nCache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        pack.size, cfg.allow_origin
    );
    sock.write_all(head.as_bytes()).await?;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = pack.file.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        sock.write_all(&chunk[..read]).await?;
    }
    sock.flush().await
}

pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

async fn respond<S: AsyncWrite + Unpin>(
    sock: &mut S,
    status: u16,
    ctype: &str,
    body: &[u8],
    cfg: &Config,
) -> std::io::Result<()> {
    respond_with_headers(sock, status, ctype, "", body, cfg).await
}

async fn respond_no_store<S: AsyncWrite + Unpin>(
    sock: &mut S,
    status: u16,
    ctype: &str,
    body: &[u8],
    cfg: &Config,
) -> std::io::Result<()> {
    respond_with_headers(sock, status, ctype, "Cache-Control: no-store\r\n", body, cfg).await
}

async fn respond_encrypted<S: AsyncWrite + Unpin>(
    sock: &mut S,
    body: &[u8],
    cfg: &Config,
) -> std::io::Result<()> {
    respond_with_headers(
        sock,
        200,
        "application/octet-stream",
        "Cache-Control: no-store\r\nX-Vex-Enc: 1\r\nAccess-Control-Expose-Headers: x-vex-enc\r\n",
        body,
        cfg,
    )
    .await
}

async fn respond_with_headers<S: AsyncWrite + Unpin>(
    sock: &mut S,
    status: u16,
    ctype: &str,
    extra_headers: &str,
    body: &[u8],
    cfg: &Config,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Headers: content-type,x-socket-protocol,x-relay-key\r\n\
         Access-Control-Allow-Methods: GET,POST,OPTIONS\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len(),
        cfg.allow_origin
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body).await?;
    sock.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn asset_http_request(request: &[u8], deadline: u64) -> Vec<u8> {
        let (server, mut client) = tokio::io::duplex(4096);
        let task = tokio::spawn(handle(
            server,
            true,
            None,
            Config::default(),
            Arc::new(lan::Registry::default()),
        ));
        client.write_all(request).await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(deadline),
            client.read_to_end(&mut bytes),
        )
        .await
        .expect("asset request must finish before the outer deadline")
        .unwrap();
        task.await.unwrap().unwrap();
        bytes
    }

    #[tokio::test(start_paused = true)]
    async fn asset_http_body_stall_gets_a_timeout_response() {
        let response = asset_http_request(
            b"POST /auth/asset HTTP/1.1\r\nHost: relay\r\nContent-Length: 10\r\n\r\n{",
            11,
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 408 Request Timeout"));
    }

    #[tokio::test(start_paused = true)]
    async fn asset_http_body_limit_is_checked_before_waiting_for_bytes() {
        let response = asset_http_request(
            b"POST /auth/asset HTTP/1.1\r\nHost: relay\r\nContent-Length: 1025\r\n\r\n",
            1,
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request"));
    }

    #[test]
    fn configured_origin_is_exact_and_star_is_any() {
        assert!(websocket_origin_allowed(
            "https://game.example",
            Some("https://game.example")
        ));
        assert!(websocket_origin_allowed(
            "https://game.example, https://www.game.example",
            Some("https://www.game.example")
        ));
        assert!(!websocket_origin_allowed(
            "https://game.example",
            Some("https://evil.example")
        ));
        assert!(!websocket_origin_allowed("https://game.example", None));
        assert!(websocket_origin_allowed("*", Some("http://localhost:3000")));
        assert!(websocket_origin_allowed("*", Some("https://evil.example")));
        assert!(websocket_origin_allowed("*", None));
    }

    #[test]
    fn relay_token_requires_one_exact_percent_decoded_value() {
        assert!(token_matches("token=s%65cret", "secret"));
        assert!(!token_matches("token=secret&token=secret", "secret"));
        assert!(!token_matches("token=secret%2", "secret"));
        assert!(!token_matches("token=secret-extra", "secret"));
    }

    #[test]
    fn relay_header_or_query_authorizes() {
        assert!(relay_authorized(
            "token=secret",
            "GET /socket/ HTTP/1.1\r\n\r\n",
            "secret"
        ));
        assert!(relay_authorized(
            "",
            "GET /socket/ HTTP/1.1\r\nX-Relay-Key: secret\r\n\r\n",
            "secret"
        ));
        assert!(!relay_authorized(
            "",
            "GET /socket/ HTTP/1.1\r\nX-Relay-Key: no\r\n\r\n",
            "secret"
        ));
    }

    #[test]
    fn socket_websocket_protocol_is_exact() {
        assert!(socket_protocol_requested(
            "GET /socket/ HTTP/1.1\r\nSec-WebSocket-Protocol: socket-v1\r\n\r\n"
        ));
        assert!(!socket_protocol_requested(
            "GET /socket/ HTTP/1.1\r\nSec-WebSocket-Protocol: socket-v1, other\r\n\r\n"
        ));
        assert!(!socket_protocol_requested("GET /socket/ HTTP/1.1\r\n\r\n"));
    }

    #[cfg(feature = "webrtc")]
    #[test]
    fn rtc_protocol_header_is_exact() {
        assert!(rtc_protocol_requested(
            "POST /rtc/offer HTTP/1.1\r\nX-Socket-Protocol: socket-v1\r\n\r\n"
        ));
        assert!(!rtc_protocol_requested(
            "POST /rtc/offer HTTP/1.1\r\nX-Socket-Protocol: socket-v1, other\r\n\r\n"
        ));
        assert!(!rtc_protocol_requested("POST /rtc/offer HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn parse_env_file_handles_comments_quotes_and_export() {
        let env = parse_env_file(
            "\u{feff}# leading comment\n\
             BIND=:9000 # inline comment\n\
             export RELAY_TOKEN='s#ecret' # keep hash inside quotes\n\
             ALLOW_ORIGIN=\"https://play.example.com\"\n\
             EMPTY=\n\
             LAN_DISABLE=false\n",
        )
        .unwrap();
        assert_eq!(env.get("BIND").map(String::as_str), Some(":9000"));
        assert_eq!(env.get("RELAY_TOKEN").map(String::as_str), Some("s#ecret"));
        assert_eq!(
            env.get("ALLOW_ORIGIN").map(String::as_str),
            Some("https://play.example.com")
        );
        assert_eq!(env.get("EMPTY").map(String::as_str), Some(""));
        assert_eq!(env.get("LAN_DISABLE").map(String::as_str), Some("false"));
        assert!(parse_env_file("NO_EQUALS_SIGN").is_err());
        assert!(parse_env_file("BAD=\"unterminated").is_err());
    }

    #[test]
    fn parse_bind_accepts_shorthands_and_unix_paths() {
        assert_eq!(parse_bind("").unwrap(), (None, None));
        assert_eq!(
            parse_bind("9000").unwrap(),
            (None, Some("127.0.0.1:9000".parse().unwrap()))
        );
        assert_eq!(
            parse_bind(":9001").unwrap(),
            (None, Some("127.0.0.1:9001".parse().unwrap()))
        );
        assert_eq!(
            parse_bind("localhost:9002").unwrap(),
            (None, Some("127.0.0.1:9002".parse().unwrap()))
        );
        assert_eq!(
            parse_bind("0.0.0.0:8080").unwrap(),
            (None, Some("0.0.0.0:8080".parse().unwrap()))
        );
        assert_eq!(
            parse_bind("/run/vex.sock").unwrap(),
            (Some(PathBuf::from("/run/vex.sock")), None)
        );
        assert_eq!(
            parse_bind("unix:/tmp/vex.sock").unwrap(),
            (Some(PathBuf::from("/tmp/vex.sock")), None)
        );
        assert!(parse_bind("not-an-address").is_err());
    }

    #[test]
    fn port_and_trust_proxy_configure_paas_mode() {
        let mut vars: HashMap<&str, String> = HashMap::new();
        vars.insert("PORT", "10000".into());
        vars.insert("TRUST_PROXY", "true".into());
        let cfg = Config::from_vars(|k| vars.get(k).cloned()).unwrap();
        assert_eq!(cfg.bind, "0.0.0.0:10000".parse::<SocketAddr>().unwrap());
        assert!(cfg.trust_proxy);

        vars.insert("BIND", "127.0.0.1:8080".into());
        let cfg = Config::from_vars(|k| vars.get(k).cloned()).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());

        assert!(Config::from_vars(|k| (k == "PORT").then(|| "notaport".into())).is_err());

        assert!(websocket_tls_ok(true, false, "GET /socket/ HTTP/1.1\r\n\r\n"));
        assert!(!websocket_tls_ok(
            false,
            false,
            "GET /socket/ HTTP/1.1\r\nX-Forwarded-Proto: https\r\n\r\n"
        ));
        assert!(websocket_tls_ok(
            false,
            true,
            "GET /socket/ HTTP/1.1\r\nX-Forwarded-Proto: https\r\n\r\n"
        ));
        assert!(websocket_tls_ok(
            false,
            true,
            "GET /socket/ HTTP/1.1\r\n\r\n"
        ));
        assert!(!websocket_tls_ok(
            false,
            true,
            "GET /socket/ HTTP/1.1\r\nX-Forwarded-Proto: http\r\n\r\n"
        ));
    }

    #[test]
    fn config_from_vars_handles_booleans_and_validation() {
        let mut vars: HashMap<&str, String> = HashMap::new();
        vars.insert("BIND", ":8181".into());
        vars.insert("LAN_DISABLE", "false".into());
        vars.insert("HOST_DISABLE", "true".into());
        vars.insert("WISP_ALLOW", "Hypixel.net, mc.example.com ".into());
        vars.insert("PUBLIC_IP", "203.0.113.5".into());
        vars.insert("RELAY_TOKEN", "abc123".into());
        #[cfg(feature = "webrtc")]
        vars.insert("RTC_ICE_SERVERS", "stun:stun.example.net:3478".into());

        let cfg = Config::from_vars(|k| vars.get(k).cloned()).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1:8181".parse::<SocketAddr>().unwrap());
        assert!(cfg.lan_enabled);
        assert!(!cfg.hosting);
        assert_eq!(cfg.allow_hosts.as_slice(), &["hypixel.net", "mc.example.com"]);
        assert_eq!(cfg.public_ip, Some("203.0.113.5".parse::<IpAddr>().unwrap()));
        assert_eq!(cfg.token.as_deref(), Some("abc123"));
        #[cfg(feature = "webrtc")]
        assert_eq!(cfg.rtc_ice_servers.len(), 1);

        let token = generate_token();
        assert!(token.len() >= 40);
        assert!(!token.contains('+') && !token.contains('/') && !token.contains('='));

        assert!(Config::from_vars(|k| (k == "LAN_PREFIX").then(|| "33".into())).is_err());
        assert!(Config::from_vars(|k| (k == "LAN_DISABLE").then(|| "maybe".into())).is_err());
        assert!(Config::from_vars(|k| (k == "PUBLIC_IP").then(|| "nope".into())).is_err());
    }

    #[cfg(feature = "webrtc")]
    #[test]
    fn parse_ice_servers_accepts_urls_or_json() {
        assert!(parse_ice_servers("").unwrap().is_empty());
        assert_eq!(
            parse_ice_servers("stun:stun.example.net:3478, stun:stun2.example.net:3478")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parse_ice_servers(r#"[{"urls":["stun:stun.example.net:3478"]}]"#)
                .unwrap()
                .len(),
            1
        );
        assert!(parse_ice_servers("http://not-stun.example").is_err());
    }

    #[test]
    fn forwarded_lan_ip_requires_a_trusted_local_proxy() {
        let headers = "GET /lan HTTP/1.1\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n";
        let peer = Some("203.0.113.9".parse().unwrap());
        assert_eq!(client_ip(headers, peer, false), peer.unwrap());
        assert_eq!(
            client_ip(headers, peer, true),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    async fn rejects_legacy_http_and_socket_bad_origin_or_token() {
        let mut cfg = Config::default();
        cfg.bind = "127.0.0.1:0".parse().unwrap();
        cfg.lan_enabled = false;
        cfg.allow_origin = "https://game.example".into();
        cfg.token = Some("secret".into());
        let addr = run(cfg).await.unwrap();

        async fn request(addr: SocketAddr, request: &str) -> Vec<u8> {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            response
        }

        let response = request(
            addr,
            "POST /auth/health HTTP/1.1\r\nHost: relay\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found"));

        let response = request(
            addr,
            "GET /socket/?token=secret HTTP/1.1\r\n\
             Host: relay\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: socket-v1\r\n\
             Origin: https://evil.example\r\n\r\n",
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 403 Forbidden"));

        let response = request(
            addr,
            "GET /socket/?token=wrong HTTP/1.1\r\n\
             Host: relay\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: socket-v1\r\n\
             Origin: https://game.example\r\n\r\n",
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 401 Unauthorized"));

        let response = request(
            addr,
            "GET /socket/?token=secret HTTP/1.1\r\n\
             Host: relay\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Origin: https://game.example\r\n\r\n",
        )
        .await;
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request"));
    }
}
