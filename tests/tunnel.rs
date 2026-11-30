use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use vex::{lan, wisp, Config};

async fn start_proxy() -> SocketAddr {
    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    vex::run(cfg).await.unwrap()
}

#[tokio::test]
async fn transport_capabilities_match_the_build() {
    let addr = start_proxy().await;
    let client = reqwest::Client::new();
    let health: serde_json::Value = client.get(format!("http://{addr}/health"))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(health["socket"], "v1");
    let expected_rtc = cfg!(feature = "webrtc");
    assert_eq!(health.get("webrtc").is_some(), expected_rtc);
    if !expected_rtc {
        let response = client.post(format!("http://{addr}/rtc/offer"))
            .json(&serde_json::json!({})).send().await.unwrap();
        assert_eq!(response.status(), 404);
    }
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(addr: SocketAddr) -> Ws {
    let mut request = format!("ws://{addr}/socket/")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", HeaderValue::from_static("http://localhost:3000"));
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("socket-v1"),
    );
    let (ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(
        response.headers().get("sec-websocket-protocol").unwrap(),
        "socket-v1"
    );
    ws
}

async fn next_packet(ws: &mut Ws) -> (u8, u32, Vec<u8>) {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for a wisp packet")
            .expect("stream ended")
            .unwrap();
        if let Message::Binary(b) = msg {
            assert!(b.len() >= 5, "wisp packet shorter than its header");
            let id = u32::from_le_bytes([b[1], b[2], b[3], b[4]]);
            return (b[0], id, b[5..].to_vec());
        }
    }
}

fn connect_packet(id: u32, port: u16, host: &str) -> Message {
    let mut payload = vec![0x01u8];
    payload.extend_from_slice(&port.to_le_bytes());
    payload.extend_from_slice(host.as_bytes());
    Message::Binary(wisp::packet(wisp::CONNECT, id, &payload))
}

#[tokio::test]
async fn advertises_buffer_on_stream_zero() {
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let (kind, id, payload) = next_packet(&mut ws).await;
    assert_eq!(kind, wisp::CONTINUE);
    assert_eq!(id, 0);
    assert_eq!(
        u32::from_le_bytes(payload[..4].try_into().unwrap()),
        wisp::BUFFER_SIZE
    );
}

#[tokio::test]
async fn dribbled_tcp_response_arrives_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let expected: Vec<u8> = (0..165u16).map(|i| (i % 251) as u8).collect();
    let reply = expected.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 16];
        sock.read_exact(&mut buf[..5]).await.unwrap();
        assert_eq!(&buf[..5], b"hello");
        for piece in reply.chunks(7) {
            sock.write_all(piece).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(sock);
    });

    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;

    ws.send(connect_packet(7, target.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 7, b"hello")))
        .await
        .unwrap();

    let mut got = Vec::new();
    let closed = loop {
        let (kind, id, payload) = next_packet(&mut ws).await;
        assert_eq!(id, 7);
        match kind {
            wisp::DATA => got.extend_from_slice(&payload),
            wisp::CLOSE => break payload[0],
            wisp::CONTINUE => {}
            other => panic!("unexpected packet type {other:#x}"),
        }
    };
    assert_eq!(got, expected, "byte stream lost or reordered across writes");
    assert_eq!(closed, 0x02, "clean EOF should close voluntarily");
}

#[tokio::test]
async fn refused_connection_reports_a_reason() {
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);

    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(connect_packet(1, port, "127.0.0.1")).await.unwrap();
    let (kind, id, payload) = next_packet(&mut ws).await;
    assert_eq!(kind, wisp::CLOSE);
    assert_eq!(id, 1);
    assert!(
        payload[0] == 0x44 || payload[0] == 0x42,
        "expected refused/unreachable, got {:#x}",
        payload[0]
    );
}

#[tokio::test]
async fn a_closed_stream_id_can_be_reused() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = first.accept().await.unwrap();
    });
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(connect_packet(7, first_addr.port(), "127.0.0.1"))
        .await
        .unwrap();
    loop {
        let (kind, id, _) = next_packet(&mut ws).await;
        if kind == wisp::CLOSE && id == 7 {
            break;
        }
    }

    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = second.accept().await.unwrap();
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).await.unwrap();
        socket.write_all(&byte).await.unwrap();
    });
    ws.send(connect_packet(7, second_addr.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 7, b"x")))
        .await
        .unwrap();
    loop {
        let (kind, id, payload) = next_packet(&mut ws).await;
        if kind == wisp::DATA && id == 7 {
            assert_eq!(payload, b"x");
            break;
        }
    }
}

#[tokio::test]
async fn duplicate_connect_does_not_replace_the_live_stream() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = first.accept().await.unwrap();
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).await.unwrap();
        socket.write_all(b"first").await.unwrap();
    });

    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second.local_addr().unwrap();
    let second_accept = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_millis(100), second.accept()).await
    });

    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(connect_packet(7, first_addr.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(connect_packet(7, second_addr.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 7, b"x")))
        .await
        .unwrap();

    loop {
        let (kind, id, payload) = next_packet(&mut ws).await;
        if kind == wisp::DATA && id == 7 {
            assert_eq!(payload, b"first");
            break;
        }
    }
    assert!(
        second_accept.await.unwrap().is_err(),
        "duplicate CONNECT replaced the live stream"
    );
}

#[tokio::test]
async fn two_streams_share_one_socket() {
    async fn echo_server(tag: u8) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.unwrap();
            let mut out = b[..n].to_vec();
            out.push(tag);
            s.write_all(&out).await.unwrap();
        });
        a
    }
    let a = echo_server(0xAA).await;
    let b = echo_server(0xBB).await;

    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(connect_packet(1, a.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(connect_packet(2, b.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 1, b"x")))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 2, b"x")))
        .await
        .unwrap();

    let mut seen = std::collections::HashMap::new();
    while seen.len() < 2 {
        let (kind, id, payload) = next_packet(&mut ws).await;
        if kind == wisp::DATA {
            seen.insert(id, payload);
        }
    }
    assert_eq!(seen[&1], b"x\xAA".to_vec());
    assert_eq!(seen[&2], b"x\xBB".to_vec());
}

#[tokio::test]
async fn tunnel_and_auth_rpc_share_one_socket() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut bytes = [0u8; 4];
        socket.read_exact(&mut bytes).await.unwrap();
        socket.write_all(&bytes).await.unwrap();
    });

    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    let addr = vex::run(cfg).await.unwrap();
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;

    ws.send(connect_packet(7, target_addr.port(), "127.0.0.1"))
        .await
        .unwrap();
    ws.send(Message::Binary(wisp::packet(wisp::DATA, 7, b"ping")))
        .await
        .unwrap();
    ws.send(Message::Text(r#"{"id":9,"path":"/auth/health"}"#.into()))
        .await
        .unwrap();

    let mut tunnel_reply = None;
    let mut auth_reply = None;
    while tunnel_reply.is_none() || auth_reply.is_none() {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for the combined socket")
            .expect("combined socket ended")
            .unwrap();
        match message {
            Message::Binary(bytes) if bytes[0] == wisp::DATA => {
                tunnel_reply = Some(bytes[5..].to_vec());
            }
            Message::Text(text) => {
                auth_reply = Some(serde_json::from_str::<serde_json::Value>(&text).unwrap());
            }
            _ => {}
        }
    }
    assert_eq!(tunnel_reply.unwrap(), b"ping");
    let auth_reply = auth_reply.unwrap();
    assert_eq!(auth_reply["id"], 9);
    assert_eq!(auth_reply["status"], 200);
    assert_eq!(auth_reply["body"]["ok"], true);
    assert_eq!(auth_reply["body"]["contract"], 2);
}

#[tokio::test]
async fn blocked_host_is_refused_before_dialling() {
    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    cfg.allow_hosts = std::sync::Arc::new(vec!["example.com".into()]);
    let addr = vex::run(cfg).await.unwrap();

    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(connect_packet(1, 25565, "evil.test"))
        .await
        .unwrap();
    let (kind, _, payload) = next_packet(&mut ws).await;
    assert_eq!(kind, wisp::CLOSE);
    assert_eq!(payload[0], 0x47, "expected 'host blocked'");
}

#[test]
fn parses_the_lan_announcement_format() {
    assert_eq!(
        lan::parse_announcement("[MOTD]A Player's world[/MOTD][AD]25565[/AD]"),
        Some(("A Player's world".to_string(), 25565))
    );
    assert_eq!(
        lan::parse_announcement("[MOTD]x[/MOTD][AD]192.168.1.5:25577[/AD]"),
        Some(("x".to_string(), 25577))
    );
    assert_eq!(lan::parse_announcement("garbage"), None);
    assert_eq!(lan::parse_announcement("[MOTD]x[/MOTD][AD]0[/AD]"), None);
}

#[test]
fn lan_entries_are_ip_matched() {
    let p = |s: &str| s.parse().unwrap();
    let loop_ip = p("127.0.0.1");
    let me = p("192.168.1.10");
    let peer = p("192.168.1.44");
    let other_lan = p("192.168.9.44");
    let public = p("203.0.113.7");

    assert!(lan::visible(loop_ip, peer, 24, None));
    assert!(lan::visible(me, peer, 24, None));
    assert!(!lan::visible(me, other_lan, 24, None));
    assert!(lan::visible(me, other_lan, 16, None));
    assert!(!lan::visible(public, peer, 24, None));
    assert!(lan::visible(public, peer, 24, Some(public)));
    assert!(!lan::visible(p("198.51.100.1"), peer, 24, Some(public)));
    assert!(lan::visible(p("::ffff:192.168.1.10"), peer, 24, None));
}

#[test]
fn host_allowlist_matches_suffixes_not_substrings() {
    let allow = vec!["example.com".to_string()];
    assert!(wisp::host_allowed(&allow, "example.com"));
    assert!(wisp::host_allowed(&allow, "mc.example.com"));
    assert!(!wisp::host_allowed(&allow, "notexample.com"));
    assert!(!wisp::host_allowed(&allow, "example.com.evil.test"));
    assert!(!wisp::host_allowed(&allow, "srv-target.attacker.test"));
    assert!(wisp::host_allowed(&[], "anything.test"));
}

#[test]
fn connect_payloads_are_parsed_or_rejected() {
    let mut p = vec![0x01u8];
    p.extend_from_slice(&25565u16.to_le_bytes());
    p.extend_from_slice(b"mc.example.com");
    assert_eq!(
        wisp::parse_connect(&p),
        Some((1, 25565, "mc.example.com".to_string()))
    );
    assert_eq!(wisp::parse_connect(&[0x01, 0x00]), None);
    assert_eq!(wisp::parse_connect(&[0x01, 0x00, 0x00]), None);
}

fn host_open_packet(port: u16, motd: &str, announce: bool) -> Message {
    let mut p = port.to_le_bytes().to_vec();
    p.extend_from_slice(&(motd.len() as u16).to_le_bytes());
    p.extend_from_slice(motd.as_bytes());
    p.push(announce as u8);
    Message::Binary(wisp::packet(wisp::HOST_OPEN, 0, &p))
}

fn mc_packet(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    wisp::write_varint(body.len() as u32, &mut out);
    out.extend_from_slice(body);
    out
}

async fn start_host(ws: &mut Ws, announce: bool) -> Option<u16> {
    let _ = next_packet(ws).await;
    ws.send(host_open_packet(0, "self-check world", announce))
        .await
        .unwrap();
    let (kind, _, payload) = next_packet(ws).await;
    if kind == wisp::HOST_ERROR && payload[0] == 3 {
        eprintln!("SKIP: no LAN interface on this box, hosting cannot be tested");
        return None;
    }
    assert_eq!(
        kind,
        wisp::HOST_OPENED,
        "HOST_OPEN was refused: {payload:?}"
    );
    let port = u16::from_le_bytes([payload[0], payload[1]]);
    let ip_len = payload[2] as usize;
    let ip = std::str::from_utf8(&payload[3..3 + ip_len]).unwrap();
    assert!(port != 0, "ephemeral port was not reported back");
    assert!(
        ip.parse::<std::net::Ipv4Addr>().is_ok(),
        "HOST_OPENED carried a bad address: {ip}"
    );
    assert_ne!(ip, "127.0.0.1", "a loopback address hosts nothing on a LAN");
    Some(port)
}

async fn assert_port_released(port: u16) {
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("port {port} still bound -- a closed session left a listener behind");
}

#[tokio::test]
async fn hosted_peer_round_trips_packets_byte_exact() {
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let Some(port) = start_host(&mut ws, false).await else {
        return;
    };

    let mut guest = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();

    let (kind, id, payload) = next_packet(&mut ws).await;
    assert_eq!(kind, wisp::PEER_OPEN);
    assert!(
        id >= wisp::PEER_ID_BASE,
        "peer ids must not collide with client ids"
    );
    assert_eq!(
        u32::from_le_bytes(payload[..4].try_into().unwrap()),
        id,
        "the id in the payload must match the header"
    );
    let addr_len = payload[4] as usize;
    assert_eq!(
        std::str::from_utf8(&payload[5..5 + addr_len]).unwrap(),
        "127.0.0.1"
    );

    let (kind, cid, _) = next_packet(&mut ws).await;
    assert_eq!(
        kind,
        wisp::CONTINUE,
        "a peer stream must arrive with credit"
    );
    assert_eq!(cid, id);

    let a = mc_packet(165, 7);
    let wire = framed(&a);
    for piece in wire.chunks(7) {
        guest.write_all(piece).await.unwrap();
        guest.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let (kind, sid, body) = next_packet(&mut ws).await;
    assert_eq!((kind, sid), (wisp::DATA, id));
    assert_eq!(body, a, "packet lost or misframed across write boundaries");

    let b = mc_packet(3, 200);
    let c = mc_packet(70_000, 99);
    let mut both = framed(&b);
    both.extend_from_slice(&framed(&c));
    guest.write_all(&both).await.unwrap();
    let (_, _, got_b) = next_packet(&mut ws).await;
    let (_, _, got_c) = next_packet(&mut ws).await;
    assert_eq!(got_b, b);
    assert_eq!(got_c, c, "a large packet did not survive re-splitting");

    let d = mc_packet(4096, 3);
    ws.send(Message::Binary(wisp::packet(wisp::DATA, id, &d)))
        .await
        .unwrap();
    let expected = framed(&d);
    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), guest.read_exact(&mut got))
        .await
        .expect("timed out reading from the guest side")
        .unwrap();
    assert_eq!(got, expected, "outbound framing is wrong on the LAN side");

    drop(guest);
    let (kind, sid, payload) = next_packet(&mut ws).await;
    assert_eq!((kind, sid, payload[0]), (wisp::CLOSE, id, 0x02));
}

#[tokio::test]
async fn host_close_releases_the_port() {
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let Some(port) = start_host(&mut ws, false).await else {
        return;
    };
    ws.send(Message::Binary(wisp::packet(wisp::HOST_CLOSE, 0, &[])))
        .await
        .unwrap();
    assert_port_released(port).await;
}

#[tokio::test]
async fn hosted_world_discovery_without_multicast_tracks_session_lifetime() {
    let addr = start_proxy().await;
    let mut host = connect(addr).await;
    let port = start_host(&mut host, true).await.expect("hosting requires an interface");
    let mut guest = connect(addr).await;
    let _ = next_packet(&mut guest).await;
    async fn listed(ws: &mut Ws, port: u16) -> bool {
        ws.send(Message::Text(r#"{"id":42,"path":"/lan"}"#.into())).await.unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
            if let Message::Text(text) = msg {
                let response: serde_json::Value = serde_json::from_str(&text).unwrap();
                return response["body"]["servers"].as_array().unwrap().iter()
                    .any(|entry| entry["port"] == port);
            }
        }
    }
    assert!(listed(&mut guest, port).await, "hosted world missing when multicast is disabled");
    host.send(Message::Binary(wisp::packet(wisp::HOST_CLOSE, 0, &[]))).await.unwrap();
    assert_port_released(port).await;
    assert!(!listed(&mut guest, port).await, "closed world still advertised");
    let mut second_host = connect(addr).await;
    let second_port = start_host(&mut second_host, true).await.unwrap();
    assert!(listed(&mut guest, second_port).await);
    second_host.close(None).await.unwrap();
    assert_port_released(second_port).await;
    assert!(!listed(&mut guest, second_port).await, "disconnected host still advertised");
}

#[tokio::test]
async fn a_closed_tab_does_not_leave_a_port_bound() {
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let Some(port) = start_host(&mut ws, false).await else {
        return;
    };
    drop(ws);
    assert_port_released(port).await;
}

#[tokio::test]
async fn a_length_that_cannot_be_minecraft_closes_loudly() {
    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let Some(port) = start_host(&mut ws, false).await else {
        return;
    };
    let mut guest = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (_, id, _) = next_packet(&mut ws).await;
    let _ = next_packet(&mut ws).await;
    guest.write_all(&[0xff, 0xff, 0xff, 0xff]).await.unwrap();
    let (kind, sid, payload) = next_packet(&mut ws).await;
    assert_eq!((kind, sid), (wisp::CLOSE, id));
    assert_eq!(
        payload[0], 0x41,
        "expected 'invalid info', got {:#x}",
        payload[0]
    );
}

#[tokio::test]
async fn hosting_can_be_switched_off() {
    let mut cfg = Config::default();
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan_enabled = false;
    cfg.hosting = false;
    let addr = vex::run(cfg).await.unwrap();
    let mut ws = connect(addr).await;
    let _ = next_packet(&mut ws).await;
    ws.send(host_open_packet(0, "x", false)).await.unwrap();
    let (kind, _, payload) = next_packet(&mut ws).await;
    assert_eq!(kind, wisp::HOST_ERROR);
    assert_eq!(payload[0], 2, "expected 'not permitted'");
}

#[tokio::test]
async fn announce_puts_the_world_on_the_lan_beacon() {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    sock.set_reuse_address(true).unwrap();
    #[cfg(unix)]
    sock.set_reuse_port(true).unwrap();
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, lan::PORT)).into())
        .unwrap();
    if sock
        .join_multicast_v4(&lan::GROUP, &Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        eprintln!("SKIP: no multicast route on this box");
        return;
    }
    if let Some(ip) = wisp::pick_lan_ip().await {
        let _ = sock.join_multicast_v4(&lan::GROUP, &ip);
    }
    sock.set_nonblocking(true).unwrap();
    let listener = tokio::net::UdpSocket::from_std(sock.into()).unwrap();

    let addr = start_proxy().await;
    let mut ws = connect(addr).await;
    let Some(port) = start_host(&mut ws, true).await else {
        return;
    };

    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !left.is_zero(),
            "no LAN beacon in 6s -- desktop players would never see the world"
        );
        let Ok(Ok((n, _))) = tokio::time::timeout(left, listener.recv_from(&mut buf)).await else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        if let Some((motd, ad_port)) = lan::parse_announcement(&text) {
            if ad_port == port {
                assert_eq!(motd, "self-check world");
                return;
            }
        }
    }
}
