#![cfg(feature = "webrtc")]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use vex::auth::{AuthService, Endpoints};
use vex::{wisp, Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use webrtc::data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
    RTCSessionDescription,
};

struct Gather(mpsc::Sender<()>);

#[async_trait]
impl PeerConnectionEventHandler for Gather {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.0.try_send(());
        }
    }
}

async fn send_logical(channel: &Arc<dyn DataChannel>, text: bool, data: &[u8]) {
    const PAYLOAD: usize = 16 * 1024 - 1;
    let chunks = data.len().max(1).div_ceil(PAYLOAD);
    for index in 0..chunks {
        let start = index * PAYLOAD;
        let end = (start + PAYLOAD).min(data.len());
        let mut wire = BytesMut::with_capacity(1 + end.saturating_sub(start));
        wire.extend_from_slice(&[(text as u8) | (((index + 1 == chunks) as u8) << 1)]);
        wire.extend_from_slice(&data[start..end]);
        channel.send(wire).await.unwrap();
    }
}

async fn recv_logical(channel: &Arc<dyn DataChannel>) -> (bool, Vec<u8>) {
    let mut data = Vec::new();
    let mut text = None;
    loop {
        match timeout(Duration::from_secs(10), channel.poll())
            .await
            .expect("data channel event timed out")
            .expect("data channel closed")
        {
            DataChannelEvent::OnMessage(message) => {
                assert!(!message.is_string);
                assert!(!message.data.is_empty());
                let flags = message.data[0];
                let this_text = flags & 1 != 0;
                assert!(text.is_none_or(|value| value == this_text));
                text = Some(this_text);
                data.extend_from_slice(&message.data[1..]);
                if flags & 2 != 0 {
                    return (this_text, data);
                }
            }
            DataChannelEvent::OnClose | DataChannelEvent::OnError => {
                panic!("data channel failed")
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn http_signaling_opens_reliable_fragmented_relay_channel() {
    let pack = {
        let mut bytes = vec![b'x'; 40_000];
        bytes[..4].copy_from_slice(b"PK\x03\x04");
        bytes
    };
    let pack_host = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pack_addr = pack_host.local_addr().unwrap();
    let served_pack = pack.clone();
    tokio::spawn(async move {
        let (mut stream, _) = pack_host.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            served_pack.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&served_pack).await.unwrap();
    });

    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    cfg.hosting = false;
    cfg.auth = Arc::new(AuthService::new(
        Endpoints::default(),
        Vec::new(),
        vec!["127.0.0.1".into()],
    ));
    let addr = vex::run(cfg).await.unwrap();

    let (gathered_tx, mut gathered_rx) = mpsc::channel(1);
    let peer = PeerConnectionBuilder::new()
        .with_handler(Arc::new(Gather(gathered_tx)))
        .with_udp_addrs(vec!["127.0.0.1:0".to_string()])
        .build()
        .await
        .unwrap();
    let channel = peer
        .create_data_channel(
            "socket-v1",
            Some(RTCDataChannelInit {
                protocol: "socket-v1".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let offer = peer.create_offer(None).await.unwrap();
    peer.set_local_description(offer).await.unwrap();
    timeout(Duration::from_secs(10), gathered_rx.recv())
        .await
        .expect("client ICE gathering timed out");
    let offer = peer.local_description().await.unwrap();

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/rtc/offer"))
        .header("origin", "http://localhost:54911")
        .header("x-socket-protocol", "socket-v1")
        .json(&offer)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let answer: RTCSessionDescription = response.json().await.unwrap();
    peer.set_remote_description(answer).await.unwrap();

    loop {
        match timeout(Duration::from_secs(10), channel.poll())
            .await
            .expect("open timed out")
            .expect("channel closed before open")
        {
            DataChannelEvent::OnOpen => break,
            DataChannelEvent::OnClose | DataChannelEvent::OnError => {
                panic!("channel failed before open")
            }
            _ => {}
        }
    }

    let (text, initial) = recv_logical(&channel).await;
    assert!(!text);
    assert_eq!(initial[0], wisp::CONTINUE);

    let request = serde_json::json!({
        "id": 7,
        "path": "/auth/health",
        "body": { "padding": "x".repeat(40_000) }
    })
    .to_string();
    send_logical(&channel, true, request.as_bytes()).await;
    let (text, response) = recv_logical(&channel).await;
    assert!(text);
    let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(response["id"], 7);
    assert_eq!(response["status"], 200);

    let request = serde_json::json!({
        "id": 9,
        "path": "/auth/pack",
        "body": { "url": format!("http://{pack_addr}/pack.zip") }
    })
    .to_string();
    send_logical(&channel, true, request.as_bytes()).await;
    let (text, response) = recv_logical(&channel).await;
    assert!(text);
    let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(response["status"], 200, "{response}");
    let hash = response["body"]["hash"].as_str().unwrap();
    let request = serde_json::json!({
        "id": 10,
        "path": "/auth/pack-data",
        "body": { "hash": hash }
    })
    .to_string();
    send_logical(&channel, true, request.as_bytes()).await;
    let mut received = Vec::new();
    loop {
        let (text, frame) = recv_logical(&channel).await;
        assert!(!text);
        assert!(frame.len() >= 5);
        assert_eq!(u32::from_le_bytes(frame[1..5].try_into().unwrap()), 10);
        match frame[0] {
            wisp::PACK_DATA => received.extend_from_slice(&frame[5..]),
            wisp::PACK_END => {
                assert_eq!(
                    u32::from_le_bytes(frame[5..9].try_into().unwrap()),
                    pack.len() as u32
                );
                break;
            }
            kind => panic!("unexpected pack frame {kind:#x}"),
        }
    }
    assert_eq!(received, pack);

    send_logical(&channel, true, br#"{"id":8,"path":"/lan","body":{}}"#).await;
    let (text, response) = recv_logical(&channel).await;
    assert!(text);
    let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(response["id"], 8);
    assert_eq!(response["status"], 200);
    assert!(response["body"]["servers"].is_array());

    channel.close().await.unwrap();
    peer.close().await.unwrap();
}
