use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vex::auth::{AuthService, Endpoints};
use vex::crypto::{ClientRequest, NodeKey};
use vex::Config;

#[tokio::test]
async fn identity_and_encrypted_web_requests_round_trip_with_hidden_token() {
    let pack_bytes = {
        let mut bytes = vec![b'P'; 8192];
        bytes[..4].copy_from_slice(b"PK\x03\x04");
        bytes
    };
    let pack_host = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pack_addr = pack_host.local_addr().unwrap();
    let served = pack_bytes.clone();
    tokio::spawn(async move {
        let (mut stream, _) = pack_host.accept().await.unwrap();
        let mut req = [0u8; 1024];
        let _ = stream.read(&mut req).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            served.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&served).await.unwrap();
    });

    let node_key = Arc::new(NodeKey::generate());
    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    cfg.allow_origin = "https://play.example.com".into();
    cfg.token = Some("super-secret-relay-token".into());
    cfg.node_key = node_key.clone();
    cfg.auth = Arc::new(AuthService::new(
        Endpoints::default(),
        Vec::new(),
        vec!["127.0.0.1".into()],
    ));
    let addr = vex::run(cfg).await.unwrap();
    let client = reqwest::Client::new();

    let identity: Value = client
        .get(format!("http://{addr}/identity"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(identity["version"], 1);
    assert_eq!(identity["suite"], "P256-HKDF-SHA256-AES256GCM");
    assert_eq!(identity["fingerprint"], node_key.fingerprint());
    let pub_bytes = URL_SAFE_NO_PAD
        .decode(identity["publicKey"].as_str().unwrap())
        .unwrap();
    assert_eq!(pub_bytes.as_slice(), node_key.public_sec1());

    let health: Value = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["fingerprint"], node_key.fingerprint());

    let sealed = ClientRequest::seal(&pub_bytes, "GET", "/health", &HashMap::new(), &Value::Null)
        .unwrap();
    let resp = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&sealed.envelope)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("x-vex-enc").unwrap(), "1");
    let wire = resp.bytes().await.unwrap();
    let opened = sealed.open_response(&wire).unwrap();
    assert_eq!(opened.status, 200);
    let body: Value = serde_json::from_slice(&opened.body).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["fingerprint"], node_key.fingerprint());

    let replay = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&sealed.envelope)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 409);

    let bad_origin_req =
        ClientRequest::seal(&pub_bytes, "GET", "/health", &HashMap::new(), &Value::Null).unwrap();
    let bad_origin = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://evil.example")
        .json(&bad_origin_req.envelope)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), 403);

    let unauth =
        ClientRequest::seal(&pub_bytes, "POST", "/auth/health", &HashMap::new(), &json!({}))
            .unwrap();
    let unauth_wire = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&unauth.envelope)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let unauth_res = unauth.open_response(&unauth_wire).unwrap();
    assert_eq!(unauth_res.status, 401);

    let mut inner_headers = HashMap::new();
    inner_headers.insert("x-relay-key".into(), "super-secret-relay-token".into());

    let auth_ok =
        ClientRequest::seal(&pub_bytes, "POST", "/auth/health", &inner_headers, &json!({}))
            .unwrap();
    let auth_wire = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&auth_ok.envelope)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let auth_res = auth_ok.open_response(&auth_wire).unwrap();
    assert_eq!(auth_res.status, 200);
    let auth_json: Value = serde_json::from_slice(&auth_res.body).unwrap();
    assert_eq!(auth_json["ok"], true);
    assert_eq!(auth_json["contract"], 2);

    let stage = ClientRequest::seal(
        &pub_bytes,
        "POST",
        "/auth/pack",
        &inner_headers,
        &json!({ "url": format!("http://{pack_addr}/pack.zip") }),
    )
    .unwrap();
    let stage_wire = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&stage.envelope)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let stage_res = stage.open_response(&stage_wire).unwrap();
    assert_eq!(stage_res.status, 200);
    let stage_json: Value = serde_json::from_slice(&stage_res.body).unwrap();
    let hash = stage_json["hash"].as_str().unwrap();

    let download = ClientRequest::seal(
        &pub_bytes,
        "POST",
        "/auth/pack-data",
        &inner_headers,
        &json!({ "hash": hash }),
    )
    .unwrap();
    let dl_wire = client
        .post(format!("http://{addr}/encrypted"))
        .header("origin", "https://play.example.com")
        .json(&download.envelope)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let dl_res = download.open_response(&dl_wire).unwrap();
    assert_eq!(dl_res.status, 200);
    assert_eq!(dl_res.content_type, "application/zip");
    assert_eq!(dl_res.body, pack_bytes);
}
