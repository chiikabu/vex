use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u8 = 1;
pub const SUITE: &str = "P256-HKDF-SHA256-AES256GCM";
pub const MAX_ENCRYPTED_BODY: usize = 2 * 1024 * 1024;
pub const MAX_ENCRYPTED_RESPONSE: usize = 20 * 1024 * 1024;

const REQ_KEY_INFO: &[u8] = b"vex-enc-v1/req-key";
const RES_KEY_INFO: &[u8] = b"vex-enc-v1/res-key";
const REQ_AAD_PREFIX: &[u8] = b"vex-enc-v1/req";
const RES_AAD_PREFIX: &[u8] = b"vex-enc-v1/res";

const REPLAY_TTL: Duration = Duration::from_secs(120);
const MAX_REPLAY_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoErrorKind {
    BadRequest,
    DecryptionFailed,
    ReplayDetected,
}

#[derive(Debug)]
pub struct CryptoError {
    pub kind: CryptoErrorKind,
    pub message: String,
}

impl CryptoError {
    fn bad(msg: impl Into<String>) -> Self {
        Self {
            kind: CryptoErrorKind::BadRequest,
            message: msg.into(),
        }
    }

    fn decrypt(msg: impl Into<String>) -> Self {
        Self {
            kind: CryptoErrorKind::DecryptionFailed,
            message: msg.into(),
        }
    }

    fn replay() -> Self {
        Self {
            kind: CryptoErrorKind::ReplayDetected,
            message: "encrypted request was already processed".into(),
        }
    }

    pub fn status(&self) -> u16 {
        match self.kind {
            CryptoErrorKind::BadRequest | CryptoErrorKind::DecryptionFailed => 400,
            CryptoErrorKind::ReplayDetected => 409,
        }
    }

    pub fn code(&self) -> &'static str {
        match self.kind {
            CryptoErrorKind::BadRequest => "bad_envelope",
            CryptoErrorKind::DecryptionFailed => "decryption_failed",
            CryptoErrorKind::ReplayDetected => "replay_detected",
        }
    }

    pub fn body(&self) -> Value {
        json!({ "error": self.code(), "message": self.message })
    }
}

#[derive(Deserialize)]
struct Envelope {
    v: u8,
    epk: String,
    salt: String,
    iv: String,
    ct: String,
}

#[derive(Debug, Deserialize)]
pub struct InnerRequest {
    #[serde(default = "default_method")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: Value,
}

fn default_method() -> String {
    "GET".into()
}

impl InnerRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct OpenedRequest {
    pub request: InnerRequest,
    pub sealer: ResponseSealer,
}

pub struct ResponseSealer {
    res_key: [u8; 32],
    res_aad: Vec<u8>,
}

impl ResponseSealer {
    pub fn seal(self, status: u16, content_type: &str, body: &[u8]) -> Result<Vec<u8>, String> {
        let ctype = content_type.as_bytes();
        let ctype_len = u16::try_from(ctype.len())
            .map_err(|_| "content-type too long for encrypted envelope".to_string())?;
        let mut plain = Vec::with_capacity(4 + ctype.len() + body.len());
        plain.extend_from_slice(&status.to_be_bytes());
        plain.extend_from_slice(&ctype_len.to_be_bytes());
        plain.extend_from_slice(ctype);
        plain.extend_from_slice(body);

        let mut iv = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let cipher = Aes256Gcm::new_from_slice(&self.res_key)
            .map_err(|_| "invalid response key".to_string())?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &plain,
                    aad: &self.res_aad,
                },
            )
            .map_err(|_| "failed to encrypt response".to_string())?;

        let mut wire = Vec::with_capacity(1 + 12 + ct.len());
        wire.push(PROTOCOL_VERSION);
        wire.extend_from_slice(&iv);
        wire.extend_from_slice(&ct);
        Ok(wire)
    }
}

pub struct NodeKey {
    secret: SecretKey,
    public_sec1: [u8; 65],
    spki_der: Vec<u8>,
    fingerprint: String,
    persistent: bool,
    replays: Mutex<HashMap<[u8; 32], Instant>>,
}

impl NodeKey {
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut rand::rngs::OsRng);
        Self::from_secret(secret, false)
    }

    pub fn from_secret(secret: SecretKey, persistent: bool) -> Self {
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let mut public_sec1 = [0u8; 65];
        public_sec1.copy_from_slice(encoded.as_bytes());
        let spki_der = public
            .to_public_key_der()
            .expect("P-256 SPKI encoding is valid")
            .as_bytes()
            .to_vec();
        let digest = Sha256::digest(public_sec1);
        let fingerprint = format!("sha256:{}", hex(&digest));
        Self {
            secret,
            public_sec1,
            spki_der,
            fingerprint,
            persistent,
            replays: Mutex::new(HashMap::new()),
        }
    }

    pub fn load(value: &str) -> Result<Self, String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Ok(Self::generate());
        }
        let raw = if !trimmed.contains('\n') && Path::new(trimmed).is_file() {
            std::fs::read_to_string(trimmed)
                .map_err(|e| format!("cannot read NODE_KEY file '{trimmed}': {e}"))?
        } else {
            trimmed.to_string()
        };
        let content = raw.trim();
        let secret = if content.starts_with("-----BEGIN") {
            SecretKey::from_pkcs8_pem(content)
                .map_err(|e| format!("invalid PKCS#8 PEM in NODE_KEY: {e}"))?
        } else {
            let bytes = decode_secret_bytes(content)
                .ok_or_else(|| "invalid NODE_KEY: expected base64url/base64/hex 32-byte P-256 key, PKCS#8 PEM, or file path".to_string())?;
            SecretKey::from_slice(&bytes)
                .map_err(|_| "invalid NODE_KEY: bytes are not a valid P-256 private key".to_string())?
        };
        Ok(Self::from_secret(secret, true))
    }

    pub fn export_secret_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.secret.to_bytes())
    }

    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_sec1)
    }

    pub fn public_sec1(&self) -> &[u8; 65] {
        &self.public_sec1
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn is_persistent(&self) -> bool {
        self.persistent
    }

    pub fn identity_json(&self) -> Value {
        json!({
            "version": PROTOCOL_VERSION,
            "suite": SUITE,
            "publicKey": self.public_key_b64(),
            "spki": STANDARD.encode(&self.spki_der),
            "fingerprint": self.fingerprint,
        })
    }

    pub fn open_request(&self, value: &Value) -> Result<OpenedRequest, CryptoError> {
        let env: Envelope = serde_json::from_value(value.clone())
            .map_err(|_| CryptoError::bad("encrypted envelope requires v, epk, salt, iv, ct"))?;
        if env.v != PROTOCOL_VERSION {
            return Err(CryptoError::bad(format!(
                "unsupported encryption version {}",
                env.v
            )));
        }

        let epk_bytes = decode_b64(&env.epk)
            .ok_or_else(|| CryptoError::bad("epk must be valid base64url"))?;
        if epk_bytes.len() != 65 || epk_bytes[0] != 0x04 {
            return Err(CryptoError::bad(
                "epk must be a 65-byte uncompressed P-256 public key",
            ));
        }
        let client_pk = PublicKey::from_sec1_bytes(&epk_bytes)
            .map_err(|_| CryptoError::bad("epk is not a valid P-256 public key"))?;

        let salt = decode_b64(&env.salt)
            .ok_or_else(|| CryptoError::bad("salt must be valid base64url"))?;
        if salt.len() != 16 {
            return Err(CryptoError::bad("salt must be 16 bytes"));
        }

        let iv = decode_b64(&env.iv)
            .ok_or_else(|| CryptoError::bad("iv must be valid base64url"))?;
        if iv.len() != 12 {
            return Err(CryptoError::bad("iv must be 12 bytes"));
        }

        let ct = decode_b64(&env.ct)
            .ok_or_else(|| CryptoError::bad("ct must be valid base64url"))?;
        if ct.len() < 16 || ct.len() > MAX_ENCRYPTED_BODY {
            return Err(CryptoError::bad("ct length is out of bounds"));
        }

        let replay_id = replay_token(&epk_bytes, &salt, &iv);
        if self.has_replay(&replay_id) {
            return Err(CryptoError::replay());
        }

        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), client_pk.as_affine());
        let (req_key, res_key) =
            derive_keys(shared.raw_secret_bytes(), &salt, &epk_bytes, &self.public_sec1);
        let req_aad = build_aad(REQ_AAD_PREFIX, &epk_bytes, &self.public_sec1, &salt);
        let res_aad = build_aad(RES_AAD_PREFIX, &epk_bytes, &self.public_sec1, &salt);

        let cipher = Aes256Gcm::new_from_slice(&req_key)
            .map_err(|_| CryptoError::decrypt("invalid derived key"))?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: &req_aad,
                },
            )
            .map_err(|_| CryptoError::decrypt("authentication failed or wrong node key"))?;

        if !self.record_replay(replay_id) {
            return Err(CryptoError::replay());
        }

        let mut request: InnerRequest = serde_json::from_slice(&plain)
            .map_err(|_| CryptoError::bad("decrypted payload must be JSON with path"))?;
        request.method = request.method.trim().to_ascii_uppercase();
        if !request.path.starts_with('/') {
            return Err(CryptoError::bad("inner path must start with '/'"));
        }

        Ok(OpenedRequest {
            request,
            sealer: ResponseSealer { res_key, res_aad },
        })
    }

    fn has_replay(&self, id: &[u8; 32]) -> bool {
        let now = Instant::now();
        let guard = self.replays.lock().unwrap();
        guard
            .get(id)
            .is_some_and(|seen| now.saturating_duration_since(*seen) < REPLAY_TTL)
    }

    fn record_replay(&self, id: [u8; 32]) -> bool {
        let now = Instant::now();
        let mut guard = self.replays.lock().unwrap();
        if guard.len() >= MAX_REPLAY_ENTRIES {
            guard.retain(|_, seen| now.saturating_duration_since(*seen) < REPLAY_TTL);
            if guard.len() >= MAX_REPLAY_ENTRIES {
                let mut entries: Vec<([u8; 32], Instant)> =
                    guard.iter().map(|(&k, &v)| (k, v)).collect();
                entries.sort_by_key(|(_, t)| *t);
                for (k, _) in entries.into_iter().take(MAX_REPLAY_ENTRIES / 2) {
                    guard.remove(&k);
                }
            }
        }
        if let Some(seen) = guard.get(&id) {
            if now.saturating_duration_since(*seen) < REPLAY_TTL {
                return false;
            }
        }
        guard.insert(id, now);
        true
    }
}

pub struct ClientRequest {
    pub envelope: Value,
    res_key: [u8; 32],
    res_aad: Vec<u8>,
}

pub struct DecryptedResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl ClientRequest {
    pub fn seal(
        server_public_sec1: &[u8],
        method: &str,
        path: &str,
        headers: &HashMap<String, String>,
        body: &Value,
    ) -> Result<Self, String> {
        let server_pk = PublicKey::from_sec1_bytes(server_public_sec1)
            .map_err(|_| "invalid server P-256 public key".to_string())?;
        let client_sk = SecretKey::random(&mut rand::rngs::OsRng);
        let client_epk = client_sk.public_key().to_encoded_point(false);
        let epk_bytes = client_epk.as_bytes();

        let mut salt = [0u8; 16];
        let mut iv = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut iv);

        let shared = diffie_hellman(client_sk.to_nonzero_scalar(), server_pk.as_affine());
        let (req_key, res_key) =
            derive_keys(shared.raw_secret_bytes(), &salt, epk_bytes, server_public_sec1);
        let req_aad = build_aad(REQ_AAD_PREFIX, epk_bytes, server_public_sec1, &salt);
        let res_aad = build_aad(RES_AAD_PREFIX, epk_bytes, server_public_sec1, &salt);

        let inner = json!({
            "method": method,
            "path": path,
            "headers": headers,
            "body": body,
        });
        let plain = serde_json::to_vec(&inner).map_err(|e| e.to_string())?;
        let cipher = Aes256Gcm::new_from_slice(&req_key).map_err(|_| "bad key".to_string())?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &plain,
                    aad: &req_aad,
                },
            )
            .map_err(|_| "encryption failed".to_string())?;

        Ok(Self {
            envelope: json!({
                "v": PROTOCOL_VERSION,
                "epk": URL_SAFE_NO_PAD.encode(epk_bytes),
                "salt": URL_SAFE_NO_PAD.encode(salt),
                "iv": URL_SAFE_NO_PAD.encode(iv),
                "ct": URL_SAFE_NO_PAD.encode(ct),
            }),
            res_key,
            res_aad,
        })
    }

    pub fn open_response(&self, wire: &[u8]) -> Result<DecryptedResponse, String> {
        if wire.len() < 1 + 12 + 16 {
            return Err("encrypted response is truncated".into());
        }
        if wire[0] != PROTOCOL_VERSION {
            return Err(format!("unsupported response version {}", wire[0]));
        }
        let iv = &wire[1..13];
        let ct = &wire[13..];
        let cipher = Aes256Gcm::new_from_slice(&self.res_key).map_err(|_| "bad key".to_string())?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: ct,
                    aad: &self.res_aad,
                },
            )
            .map_err(|_| "response authentication failed (untrusted or tampered node)".to_string())?;
        if plain.len() < 4 {
            return Err("decrypted response header is truncated".into());
        }
        let status = u16::from_be_bytes([plain[0], plain[1]]);
        let ctype_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
        if plain.len() < 4 + ctype_len {
            return Err("decrypted response content-type is truncated".into());
        }
        let content_type = String::from_utf8(plain[4..4 + ctype_len].to_vec())
            .map_err(|_| "decrypted content-type is not UTF-8".to_string())?;
        let body = plain[4 + ctype_len..].to_vec();
        Ok(DecryptedResponse {
            status,
            content_type,
            body,
        })
    }
}

fn derive_keys(
    shared_secret: &[u8],
    salt: &[u8],
    client_epk: &[u8],
    server_pk: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut req_info = Vec::with_capacity(REQ_KEY_INFO.len() + client_epk.len() + server_pk.len());
    req_info.extend_from_slice(REQ_KEY_INFO);
    req_info.extend_from_slice(client_epk);
    req_info.extend_from_slice(server_pk);

    let mut res_info = Vec::with_capacity(RES_KEY_INFO.len() + client_epk.len() + server_pk.len());
    res_info.extend_from_slice(RES_KEY_INFO);
    res_info.extend_from_slice(client_epk);
    res_info.extend_from_slice(server_pk);

    let mut req_key = [0u8; 32];
    let mut res_key = [0u8; 32];
    hk.expand(&req_info, &mut req_key)
        .expect("32-byte HKDF output is valid");
    hk.expand(&res_info, &mut res_key)
        .expect("32-byte HKDF output is valid");
    (req_key, res_key)
}

fn build_aad(prefix: &[u8], client_epk: &[u8], server_pk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + client_epk.len() + server_pk.len() + salt.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(client_epk);
    aad.extend_from_slice(server_pk);
    aad.extend_from_slice(salt);
    aad
}

fn replay_token(epk: &[u8], salt: &[u8], iv: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(epk);
    hasher.update(salt);
    hasher.update(iv);
    hasher.finalize().into()
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    let s = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD.decode(input.trim()))
        .ok()
}

fn decode_secret_bytes(input: &str) -> Option<Vec<u8>> {
    if input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(32);
        for chunk in input.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(chunk).ok()?;
            out.push(u8::from_str_radix(s, 16).ok()?);
        }
        return Some(out);
    }
    let bytes = decode_b64(input)?;
    (bytes.len() == 32).then_some(bytes)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_export_and_reload_preserve_fingerprint() {
        let key = NodeKey::generate();
        let exported = key.export_secret_b64();
        let reloaded = NodeKey::load(&exported).unwrap();
        assert!(reloaded.is_persistent());
        assert_eq!(key.fingerprint(), reloaded.fingerprint());
        assert_eq!(key.public_sec1(), reloaded.public_sec1());
        assert!(key.fingerprint().starts_with("sha256:"));
        assert_eq!(key.fingerprint().len(), 7 + 64);
    }

    #[test]
    fn round_trip_encrypts_authenticates_and_blocks_replay_and_tamper() {
        let node = NodeKey::generate();
        let other = NodeKey::generate();

        let mut headers = HashMap::new();
        headers.insert("x-relay-key".into(), "top-secret".into());
        let client = ClientRequest::seal(
            node.public_sec1(),
            "POST",
            "/auth/health",
            &headers,
            &json!({ "hello": "world" }),
        )
        .unwrap();

        let wrong = other.open_request(&client.envelope);
        assert!(matches!(
            wrong.err().map(|e| e.kind),
            Some(CryptoErrorKind::DecryptionFailed)
        ));

        let opened = node.open_request(&client.envelope).unwrap();
        assert_eq!(opened.request.method, "POST");
        assert_eq!(opened.request.path, "/auth/health");
        assert_eq!(opened.request.header("X-Relay-Key"), Some("top-secret"));
        assert_eq!(opened.request.body["hello"], "world");

        let wire = opened
            .sealer
            .seal(200, "application/json", br#"{"ok":true}"#)
            .unwrap();
        let reply = client.open_response(&wire).unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.content_type, "application/json");
        assert_eq!(reply.body, br#"{"ok":true}"#);

        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(client.open_response(&tampered).is_err());

        let replay = node.open_request(&client.envelope);
        assert!(matches!(
            replay.err().map(|e| e.kind),
            Some(CryptoErrorKind::ReplayDetected)
        ));
    }
}
