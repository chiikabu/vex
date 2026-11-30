use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthService;
use crate::lan;

pub const MAX_MESSAGE: usize = 64 * 1024;
pub(crate) const MAX_IN_FLIGHT: usize = 8;
pub(crate) const MAX_QUEUED: usize = 256;
pub(crate) const QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Deserialize)]
struct Request {
    id: u32,
    path: String,
    #[serde(default)]
    body: Value,
}

pub(crate) fn request_id(text: &str) -> u32 {
    serde_json::from_str::<Request>(text)
        .map(|request| request.id)
        .unwrap_or(0)
}

pub(crate) fn pack_data_request(text: &str) -> Option<(u32, String)> {
    let request: Request = serde_json::from_str(text).ok()?;
    (request.path == "/auth/pack-data").then(|| {
        (
            request.id,
            request.body["hash"].as_str().unwrap_or_default().to_owned(),
        )
    })
}

pub(crate) async fn dispatch(
    auth: &AuthService,
    lan: &lan::Registry,
    peer: IpAddr,
    lan_prefix: u8,
    public_ip: Option<IpAddr>,
    text: &str,
) -> Value {
    let request: Request = match serde_json::from_str(text) {
        Ok(request) => request,
        Err(_) => return error(0, 400, "bad_request", "auth RPC request is not valid JSON"),
    };
    let (status, body) = if request.path == "/lan" {
        let servers = lan
            .visible_to(peer, lan_prefix, public_ip)
            .into_iter()
            .map(|entry| json!({ "name": entry.name, "host": entry.addr, "port": entry.port }))
            .collect::<Vec<_>>();
        (200, json!({ "servers": servers }))
    } else {
        auth.dispatch(&request.path, &request.body).await
    };
    json!({ "id": request.id, "status": status, "body": body })
}

pub(crate) fn error(id: u32, status: u16, code: &str, message: &str) -> Value {
    json!({
        "id": id,
        "status": status,
        "body": { "error": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(lan: &lan::Registry, text: &str) -> Value {
        dispatch(
            &AuthService::default(),
            lan,
            "127.0.0.1".parse().unwrap(),
            24,
            None,
            text,
        )
        .await
    }

    #[tokio::test]
    async fn request_is_correlated_and_health_is_in_process() {
        let reply = request(
            &lan::Registry::default(),
            r#"{"id":17,"path":"/auth/health"}"#,
        )
        .await;
        assert_eq!(reply["id"], 17);
        assert_eq!(reply["status"], 200);
        assert_eq!(reply["body"]["contract"], 2);
    }

    #[tokio::test]
    async fn unknown_paths_are_refused() {
        let reply = request(
            &lan::Registry::default(),
            r#"{"id":9,"path":"http://example.test/"}"#,
        )
        .await;
        assert_eq!(reply["id"], 9);
        assert_eq!(reply["status"], 400);
        assert_eq!(reply["body"]["error"], "bad_path");
    }

    #[tokio::test]
    async fn lan_uses_the_socket_clients_visibility_scope() {
        let lan = lan::Registry::default();
        lan.insert(lan::Entry {
            name: "Local world".into(),
            addr: "192.168.1.20".parse().unwrap(),
            port: 25565,
            seen: std::time::Instant::now(),
        });
        let reply = request(&lan, r#"{"id":3,"path":"/lan"}"#).await;
        assert_eq!(reply["status"], 200);
        assert_eq!(reply["body"]["servers"][0]["name"], "Local world");
    }
}
