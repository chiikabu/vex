use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::WeakSender;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::auth::AuthService;
use crate::auth_ws;
use crate::lan;

pub const CONNECT: u8 = 0x01;
pub const DATA: u8 = 0x02;
pub const CONTINUE: u8 = 0x03;
pub const CLOSE: u8 = 0x04;

pub const HOST_OPEN: u8 = 0x10;
pub const HOST_OPENED: u8 = 0x11;
pub const HOST_ERROR: u8 = 0x12;
pub const PEER_OPEN: u8 = 0x13;
pub const HOST_CLOSE: u8 = 0x14;
pub const PACK_DATA: u8 = 0x20;
pub const PACK_END: u8 = 0x21;

pub const BUFFER_SIZE: u32 = 16;
pub const MAX_PACKET: u32 = 1 << 21;
pub const PEER_ID_BASE: u32 = 0x8000_0000;

const REASON_VOLUNTARY: u8 = 0x02;
const REASON_NETWORK_ERROR: u8 = 0x03;
const REASON_INVALID_INFO: u8 = 0x41;
const REASON_UNREACHABLE: u8 = 0x42;
const REASON_REFUSED: u8 = 0x44;
const REASON_BLOCKED: u8 = 0x47;

const HOST_ERR_PORT_IN_USE: u8 = 1;
const HOST_ERR_NOT_PERMITTED: u8 = 2;
const HOST_ERR_NO_LAN: u8 = 3;

const OUTBOUND_QUEUE: usize = 4;
const STREAM_QUEUE: usize = 8;
const REGISTRATION_QUEUE: usize = 4;
const TCP_READ_BUFFER: usize = 4 * 1024;
const MAX_BUFFERED_INPUT: usize = 2 * 1024 * 1024;
const MAX_STREAMS_PER_SOCKET: usize = 128;
const PACK_CHUNK: usize = 16 * 1024;

pub fn packet(kind: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.push(kind);
    v.extend_from_slice(&stream_id.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

pub fn parse_connect(payload: &[u8]) -> Option<(u8, u16, String)> {
    if payload.len() < 3 {
        return None;
    }
    let kind = payload[0];
    let port = u16::from_le_bytes([payload[1], payload[2]]);
    let host = String::from_utf8(payload[3..].to_vec()).ok()?;
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    Some((kind, port, host))
}

pub fn parse_host_open(payload: &[u8]) -> Option<(u16, String, bool)> {
    if payload.len() < 5 {
        return None;
    }
    let port = u16::from_le_bytes([payload[0], payload[1]]);
    let motd_len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    let end = 4 + motd_len;
    if payload.len() < end + 1 {
        return None;
    }
    let motd = String::from_utf8(payload[4..end].to_vec()).ok()?;
    Some((port, motd, payload[end] != 0))
}

pub fn host_allowed(allow: &[String], host: &str) -> bool {
    if allow.is_empty() {
        return true;
    }
    let host = host.to_ascii_lowercase();
    allow
        .iter()
        .any(|a| host == *a || host.ends_with(&format!(".{a}")))
}

pub fn write_varint(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return;
        }
    }
}

pub fn try_read_varint(buf: &[u8]) -> Result<Option<(u32, usize)>, ()> {
    let mut value: u32 = 0;
    for i in 0..3 {
        let Some(&b) = buf.get(i) else {
            return Ok(None);
        };
        value |= ((b & 0x7f) as u32) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    Err(())
}

enum Outbound {
    Message(Message),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
struct Tx(mpsc::Sender<Outbound>);

impl Tx {
    async fn send(&self, message: Message) -> Result<(), ()> {
        self.0
            .send(Outbound::Message(message))
            .await
            .map_err(|_| ())
    }

    async fn flush(&self) -> Result<(), ()> {
        let (done, wait) = oneshot::channel();
        self.0.send(Outbound::Flush(done)).await.map_err(|_| ())?;
        wait.await.map_err(|_| ())
    }
}

async fn stream_pack(tx: Tx, auth: Arc<AuthService>, id: u32, hash: String) {
    let mut pack = match auth.take_pack(&hash).await {
        Ok(pack) => pack,
        Err(error) => {
            let reply = auth_ws::error(id, error.status, error.code, &error.message);
            let _ = tx.send(Message::Text(reply.to_string().into())).await;
            return;
        }
    };
    let mut buf = vec![0; PACK_CHUNK];
    loop {
        let read = match pack.file.read(&mut buf).await {
            Ok(read) => read,
            Err(_) => {
                let reply = auth_ws::error(
                    id,
                    500,
                    "pack_failed",
                    "cannot read the staged resource pack",
                );
                let _ = tx.send(Message::Text(reply.to_string().into())).await;
                return;
            }
        };
        if read == 0 {
            break;
        }
        if tx
            .send(Message::Binary(packet(PACK_DATA, id, &buf[..read])))
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = tx
        .send(Message::Binary(packet(
            PACK_END,
            id,
            &(pack.size as u32).to_le_bytes(),
        )))
        .await;
}

enum Registration {
    Open(u32, mpsc::Sender<QueuedChunk>, oneshot::Sender<bool>),
    Close(u32, WeakSender<QueuedChunk>, oneshot::Sender<()>),
}

struct QueuedChunk {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

struct StreamState {
    tx: mpsc::Sender<QueuedChunk>,
    consumed: u32,
}

async fn unregister(
    reg: &mpsc::Sender<Registration>,
    id: u32,
    registration: WeakSender<QueuedChunk>,
) {
    let (done, wait) = oneshot::channel();
    if reg
        .send(Registration::Close(id, registration, done))
        .await
        .is_ok()
    {
        let _ = wait.await;
    }
}

async fn close_and_unregister(
    tx: &Tx,
    reg: &mpsc::Sender<Registration>,
    id: u32,
    reason: u8,
    registration: WeakSender<QueuedChunk>,
) {
    if tx
        .send(Message::Binary(packet(CLOSE, id, &[reason])))
        .await
        .is_ok()
    {
        let _ = tx.flush().await;
    }
    unregister(reg, id, registration).await;
}

#[derive(Clone)]
pub struct Options {
    pub allow_hosts: Arc<Vec<String>>,
    pub hosting: bool,
    pub auth: Arc<AuthService>,
    pub lan: Arc<lan::Registry>,
    pub peer: IpAddr,
    pub lan_prefix: u8,
    pub public_ip: Option<IpAddr>,
}

pub async fn serve<S>(ws: WebSocketStream<S>, opts: Options)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sink, stream) = ws.split();
    serve_transport(stream, sink, opts).await;
}

pub(crate) async fn serve_transport<St, Si, E>(stream: St, sink: Si, opts: Options)
where
    St: Stream<Item = Result<Message, E>>,
    Si: Sink<Message> + Send + 'static,
{
    futures_util::pin_mut!(stream);
    let (outbound, mut rx) = mpsc::channel::<Outbound>(OUTBOUND_QUEUE);
    let tx = Tx(outbound);

    let writer = tokio::spawn(async move {
        futures_util::pin_mut!(sink);
        while let Some(outbound) = rx.recv().await {
            match outbound {
                Outbound::Message(msg) => {
                    if sink.send(msg).await.is_err() {
                        break;
                    }
                }
                Outbound::Flush(done) => {
                    let _ = done.send(());
                }
            }
        }
        let _ = sink.close().await;
    });

    let _ = tx
        .send(Message::Binary(packet(
            CONTINUE,
            0,
            &BUFFER_SIZE.to_le_bytes(),
        )))
        .await;

    let mut streams: HashMap<u32, StreamState> = HashMap::new();
    let mut closing: HashSet<u32> = HashSet::new();
    let (reg_tx, mut reg_rx) = mpsc::channel::<Registration>(REGISTRATION_QUEUE);
    let input_budget = Arc::new(Semaphore::new(MAX_BUFFERED_INPUT));
    let mut host: Vec<JoinHandle<()>> = Vec::new();
    let auth_permits = Arc::new(Semaphore::new(auth_ws::MAX_IN_FLIGHT));
    let mut auth_requests = JoinSet::new();

    loop {
        let message = tokio::select! {
            Some(reg) = reg_rx.recv() => {
                match reg {
                    Registration::Open(id, stream_tx, accepted) => {
                        if closing.contains(&id)
                            || streams.contains_key(&id)
                            || streams.len() >= MAX_STREAMS_PER_SOCKET
                        {
                            let _ = accepted.send(false);
                        } else {
                            streams.insert(id, StreamState { tx: stream_tx, consumed: 0 });
                            let _ = accepted.send(true);
                        }
                    }
                    Registration::Close(id, tx, done) => {
                        if streams.get(&id).is_some_and(|stream| {
                            tx.upgrade()
                                .is_some_and(|tx| stream.tx.same_channel(&tx))
                        }) {
                            streams.remove(&id);
                        }
                        closing.remove(&id);
                        let _ = done.send(());
                    }
                }
                continue;
            }
            _ = auth_requests.join_next(), if !auth_requests.is_empty() => {
                continue;
            }
            msg = stream.next() => match msg {
                Some(Ok(message)) => message,
                _ => break,
            },
        };
        let mut buf = match message {
            Message::Binary(buf) => buf,
            Message::Text(text) if text.len() <= auth_ws::MAX_MESSAGE => {
                let tx = tx.clone();
                let auth = opts.auth.clone();
                let lan = opts.lan.clone();
                let peer = opts.peer;
                let lan_prefix = opts.lan_prefix;
                let public_ip = opts.public_ip;
                let id = auth_ws::request_id(text.as_ref());
                if auth_requests.len() >= auth_ws::MAX_QUEUED {
                    let reply = auth_ws::error(
                        id,
                        429,
                        "too_many_requests",
                        "too many auth requests are already queued",
                    );
                    let _ = tx.send(Message::Text(reply.to_string().into())).await;
                    continue;
                }
                let permits = auth_permits.clone();
                auth_requests.spawn(async move {
                    let _permit =
                        match tokio::time::timeout(auth_ws::QUEUE_WAIT, permits.acquire_owned()).await {
                            Ok(Ok(permit)) => permit,
                            _ => {
                                let reply = auth_ws::error(
                                    id,
                                    429,
                                    "too_many_requests",
                                    "the auth request waited too long for a slot",
                                );
                                let _ = tx.send(Message::Text(reply.to_string().into())).await;
                                return;
                            }
                        };
                    if let Some((id, hash)) = auth_ws::pack_data_request(text.as_ref()) {
                        stream_pack(tx, auth, id, hash).await;
                        return;
                    }
                    let reply =
                        auth_ws::dispatch(&auth, &lan, peer, lan_prefix, public_ip, text.as_ref())
                            .await;
                    let _ = tx.send(Message::Text(reply.to_string().into())).await;
                });
                continue;
            }
            Message::Text(_) => {
                let reply =
                    auth_ws::error(0, 413, "request_too_large", "auth request is too large");
                let _ = tx.send(Message::Text(reply.to_string().into())).await;
                continue;
            }
            Message::Ping(payload) => {
                let _ = tx.send(Message::Pong(payload)).await;
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(_) => break,
            _ => continue,
        };
        if buf.len() < 5 {
            continue;
        }
        let kind = buf[0];
        let id = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);

        match kind {
            CONNECT => {
                let Some((stream_kind, port, host_name)) = parse_connect(&buf[5..]) else {
                    let _ = tx
                        .send(Message::Binary(packet(CLOSE, id, &[REASON_INVALID_INFO])))
                        .await;
                    continue;
                };
                if stream_kind != 1 {
                    let _ = tx
                        .send(Message::Binary(packet(CLOSE, id, &[REASON_INVALID_INFO])))
                        .await;
                    continue;
                }
                if !host_allowed(&opts.allow_hosts, &host_name) {
                    let _ = tx
                        .send(Message::Binary(packet(CLOSE, id, &[REASON_BLOCKED])))
                        .await;
                    continue;
                }
                if closing.contains(&id) || streams.contains_key(&id) {
                    continue;
                }
                if streams.len() >= MAX_STREAMS_PER_SOCKET {
                    let _ = tx
                        .send(Message::Binary(packet(CLOSE, id, &[REASON_BLOCKED])))
                        .await;
                    continue;
                }
                let (dtx, drx) = mpsc::channel::<QueuedChunk>(STREAM_QUEUE);
                streams.insert(
                    id,
                    StreamState {
                        tx: dtx.clone(),
                        consumed: 0,
                    },
                );
                tokio::spawn(open_stream(
                    id,
                    host_name,
                    port,
                    drx,
                    dtx.downgrade(),
                    tx.clone(),
                    reg_tx.clone(),
                    opts.allow_hosts.clone(),
                ));
            }
            DATA => {
                buf.drain(..5);
                let permit = match input_budget
                    .clone()
                    .acquire_many_owned(buf.len() as u32)
                    .await
                {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let mut remove = false;
                let mut refill = false;
                if let Some(stream) = streams.get_mut(&id) {
                    if stream
                        .tx
                        .send(QueuedChunk {
                            data: buf,
                            _permit: permit,
                        })
                        .await
                        .is_err()
                    {
                        remove = true;
                    } else {
                        stream.consumed += 1;
                        if stream.consumed >= BUFFER_SIZE / 2 {
                            stream.consumed = 0;
                            refill = true;
                        }
                    }
                }
                if remove {
                    streams.remove(&id);
                    closing.insert(id);
                    continue;
                }
                if refill {
                    let _ = tx
                        .send(Message::Binary(packet(
                            CONTINUE,
                            id,
                            &BUFFER_SIZE.to_le_bytes(),
                        )))
                        .await;
                }
            }
            CLOSE => {
                if streams.remove(&id).is_some() {
                    closing.insert(id);
                }
            }
            HOST_OPEN => {
                for t in host.drain(..) {
                    t.abort();
                }
                match parse_host_open(&buf[5..]) {
                    _ if !opts.hosting => {
                        let _ = tx
                            .send(Message::Binary(packet(
                                HOST_ERROR,
                                0,
                                &[HOST_ERR_NOT_PERMITTED],
                            )))
                            .await;
                    }
                    Some((port, motd, announce)) => {
                        host = open_host(port, motd, announce, &tx, &reg_tx, &opts).await;
                    }
                    None => {
                        let _ = tx
                            .send(Message::Binary(packet(
                                HOST_ERROR,
                                0,
                                &[HOST_ERR_NOT_PERMITTED],
                            )))
                            .await;
                    }
                }
            }
            HOST_CLOSE => {
                for t in host.drain(..) {
                    t.abort();
                }
                streams.retain(|k, _| *k < PEER_ID_BASE);
            }
            _ => {}
        }
    }

    for t in host {
        t.abort();
    }
    auth_requests.abort_all();
    drop(streams);
    drop(tx);
    let _ = writer.await;
}

async fn open_host(
    port: u16,
    motd: String,
    announce: bool,
    tx: &Tx,
    reg_tx: &mpsc::Sender<Registration>,
    opts: &Options,
) -> Vec<JoinHandle<()>> {
    async fn fail(tx: &Tx, reason: u8) -> Vec<JoinHandle<()>> {
        let _ = tx
            .send(Message::Binary(packet(HOST_ERROR, 0, &[reason])))
            .await;
        Vec::new()
    }

    let Some(ip) = pick_lan_ip().await else {
        return fail(tx, HOST_ERR_NO_LAN).await;
    };
    let listener = match TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            return fail(tx, HOST_ERR_PORT_IN_USE).await
        }
        Err(_) => return fail(tx, HOST_ERR_NOT_PERMITTED).await,
    };
    let bound = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return fail(tx, HOST_ERR_NOT_PERMITTED).await,
    };

    let registration = announce.then(|| opts.lan.register_host(lan::Entry {
        name: motd.clone(),
        addr: ip,
        port: bound,
        seen: std::time::Instant::now(),
    }, opts.peer));
    let ip_text = ip.to_string();
    let mut payload = bound.to_le_bytes().to_vec();
    payload.push(ip_text.len() as u8);
    payload.extend_from_slice(ip_text.as_bytes());
    let _ = tx
        .send(Message::Binary(packet(HOST_OPENED, 0, &payload)))
        .await;

    let peer_tx = tx.clone();
    let peer_reg = reg_tx.clone();
    let mut tasks = vec![tokio::spawn(async move {
        let _registration = registration;
        accept_peers(listener, peer_tx, peer_reg).await;
    })];
    if announce && !ip.is_loopback() {
        tasks.push(tokio::spawn(announce_lan(motd, bound, ip)));
    }
    tasks
}

async fn accept_peers(listener: TcpListener, tx: Tx, reg: mpsc::Sender<Registration>) {
    let mut next = PEER_ID_BASE;
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let id = next;
        next = next.checked_add(1).unwrap_or(PEER_ID_BASE);

        let addr = peer.ip().to_string();
        let mut payload = id.to_le_bytes().to_vec();
        payload.push(addr.len() as u8);
        payload.extend_from_slice(addr.as_bytes());

        let (dtx, drx) = mpsc::channel::<QueuedChunk>(STREAM_QUEUE);
        let (accepted_tx, accepted_rx) = oneshot::channel();
        if reg
            .send(Registration::Open(id, dtx.clone(), accepted_tx))
            .await
            .is_err()
        {
            return;
        }
        if accepted_rx.await != Ok(true) {
            continue;
        }
        if tx
            .send(Message::Binary(packet(PEER_OPEN, id, &payload)))
            .await
            .is_err()
        {
            return;
        }
        let _ = tx
            .send(Message::Binary(packet(
                CONTINUE,
                id,
                &BUFFER_SIZE.to_le_bytes(),
            )))
            .await;
        tokio::spawn(peer_stream(
            id,
            sock,
            drx,
            dtx.downgrade(),
            tx.clone(),
            reg.clone(),
        ));
    }
}

async fn peer_stream(
    id: u32,
    sock: TcpStream,
    mut rx: mpsc::Receiver<QueuedChunk>,
    registration: WeakSender<QueuedChunk>,
    tx: Tx,
    reg: mpsc::Sender<Registration>,
) {
    let _ = sock.set_nodelay(true);
    let (mut read, mut write) = sock.into_split();

    let mut up = tokio::spawn(async move {
        while let Some(pkt) = rx.recv().await {
            let mut framed = Vec::with_capacity(pkt.data.len() + 3);
            write_varint(pkt.data.len() as u32, &mut framed);
            framed.extend_from_slice(&pkt.data);
            if write.write_all(&framed).await.is_err() {
                return;
            }
        }
        let _ = write.shutdown().await;
    });

    let mut buf = vec![0u8; TCP_READ_BUFFER];
    let mut pending: Vec<u8> = Vec::new();
    let reason = 'pump: loop {
        let read_result = tokio::select! {
            _ = &mut up => break REASON_VOLUNTARY,
            result = read.read(&mut buf) => result,
        };
        match read_result {
            Ok(0) => break REASON_VOLUNTARY,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
            Err(_) => break REASON_NETWORK_ERROR,
        }
        loop {
            let (len, read_bytes) = match try_read_varint(&pending) {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(()) => break 'pump REASON_INVALID_INFO,
            };
            if len > MAX_PACKET {
                break 'pump REASON_INVALID_INFO;
            }
            if pending.len() < read_bytes + len as usize {
                break;
            }
            let body = pending[read_bytes..read_bytes + len as usize].to_vec();
            pending.drain(..read_bytes + len as usize);
            if tx
                .send(Message::Binary(packet(DATA, id, &body)))
                .await
                .is_err()
            {
                up.abort();
                unregister(&reg, id, registration.clone()).await;
                return;
            }
        }
    };
    close_and_unregister(&tx, &reg, id, reason, registration).await;
    up.abort();
}

async fn announce_lan(motd: String, port: u16, ip: Ipv4Addr) {
    let sock = match bind_beacon(ip) {
        Ok(s) => s,
        Err(e) => return eprintln!("lan: cannot announce ({e})"),
    };
    let message = format!("[MOTD]{motd}[/MOTD][AD]{port}[/AD]").into_bytes();
    let mut ticker = tokio::time::interval(Duration::from_millis(1500));
    loop {
        ticker.tick().await;
        if let Err(e) = sock
            .send_to(&message, (crate::lan::GROUP, crate::lan::PORT))
            .await
        {
            eprintln!("lan: announce failed ({e})");
            return;
        }
    }
}

fn bind_beacon(ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock.bind(&std::net::SocketAddr::from((ip, 0)).into())?;
    let _ = sock.set_multicast_if_v4(&ip);
    let _ = sock.set_multicast_loop_v4(true);
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

const LAN_PROBE: Duration = Duration::from_millis(250);

pub async fn first_dialable(candidates: &[Ipv4Addr]) -> Ipv4Addr {
    let Ok(probe) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return candidates.first().copied().unwrap_or(Ipv4Addr::LOCALHOST);
    };
    let Ok(port) = probe.local_addr().map(|a| a.port()) else {
        return candidates.first().copied().unwrap_or(Ipv4Addr::LOCALHOST);
    };
    for ip in candidates {
        let reached = tokio::time::timeout(LAN_PROBE, async {
            let (accepted, connected) = tokio::join!(probe.accept(), TcpStream::connect((*ip, port)));
            accepted.is_ok() && connected.is_ok()
        })
        .await;
        if reached == Ok(true) {
            return *ip;
        }
    }
    Ipv4Addr::LOCALHOST
}

pub async fn pick_lan_ip() -> Option<Ipv4Addr> {
    let mut candidates = Vec::new();
    candidates.extend(local_lan_ip());
    for ip in interface_ipv4s() {
        if !candidates.contains(&ip) {
            candidates.push(ip);
        }
    }
    Some(first_dialable(&candidates).await)
}

#[cfg(unix)]
fn interface_ipv4s() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    // SAFETY: getifaddrs hands back a list we only read and then free with freeifaddrs.
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as libc::c_int;
            if ifa.ifa_addr.is_null()
                || flags & libc::IFF_UP == 0
                || flags & libc::IFF_LOOPBACK != 0
                || flags & libc::IFF_POINTOPOINT != 0
                || i32::from((*ifa.ifa_addr).sa_family) != libc::AF_INET
            {
                continue;
            }
            let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !ip.is_link_local() && !ip.is_unspecified() {
                out.push(ip);
            }
        }
        libc::freeifaddrs(head);
    }
    out.sort_by_key(|ip| !ip.is_private());
    out
}

#[cfg(not(unix))]
fn interface_ipv4s() -> Vec<Ipv4Addr> {
    Vec::new()
}

pub fn local_lan_ip() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect(("192.0.2.1", 9)).ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

async fn resolve_srv(host: &str, port: u16) -> (String, u16) {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return (host.to_string(), port);
    }
    match srv_lookup(host).await {
        Some((target, sport)) => (target, sport),
        None => (host.to_string(), port),
    }
}

async fn srv_lookup(host: &str) -> Option<(String, u16)> {
    let query = build_srv_query(&format!("_minecraft._tcp.{host}"));
    let resolver = resolver_addr();
    let sock = UdpSocket::bind(if resolver.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await
    .ok()?;
    sock.connect(resolver).await.ok()?;
    sock.send(&query).await.ok()?;
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_srv(&buf[..n])
}

fn resolver_addr() -> std::net::SocketAddr {
    resolver_from(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
}

fn resolver_from(txt: &str) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let mut any: Option<IpAddr> = None;
    for line in txt.lines() {
        if let Some(rest) = line.trim().strip_prefix("nameserver ") {
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                if ip.is_ipv4() {
                    return SocketAddr::new(ip, 53);
                }
                any.get_or_insert(ip);
            }
        }
    }
    SocketAddr::new(any.unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53)
}

fn build_srv_query(qname: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(20 + qname.len());
    q.extend_from_slice(&0x1234u16.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in qname.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&33u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn parse_srv(msg: &[u8]) -> Option<(String, u16)> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = read_name(msg, pos)?.1 + 4;
    }
    let mut best: Option<(u16, u16, String, u16)> = None;
    for _ in 0..ancount {
        pos = read_name(msg, pos)?.1;
        let rtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*msg.get(pos + 8)?, *msg.get(pos + 9)?]) as usize;
        let rdata = pos + 10;
        if rtype == 33 && rdlen >= 6 {
            let prio = u16::from_be_bytes([*msg.get(rdata)?, *msg.get(rdata + 1)?]);
            let weight = u16::from_be_bytes([*msg.get(rdata + 2)?, *msg.get(rdata + 3)?]);
            let sport = u16::from_be_bytes([*msg.get(rdata + 4)?, *msg.get(rdata + 5)?]);
            let target = read_name(msg, rdata + 6)?.0;
            let better = match &best {
                None => true,
                Some((bp, bw, _, _)) => prio < *bp || (prio == *bp && weight > *bw),
            };
            if better {
                best = Some((prio, weight, target, sport));
            }
        }
        pos = rdata + rdlen;
    }
    match best {
        Some((_, _, t, p)) if !t.is_empty() && t != "." => Some((t, p)),
        _ => None,
    }
}

fn read_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_after: Option<usize> = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            end_after.get_or_insert(pos + 2);
            hops += 1;
            if hops > 128 {
                return None;
            }
            pos = ptr;
        } else if len == 0 {
            end_after.get_or_insert(pos + 1);
            break;
        } else {
            let s = pos + 1;
            let e = s + len;
            labels.push(std::str::from_utf8(msg.get(s..e)?).ok()?.to_string());
            pos = e;
        }
    }
    Some((labels.join("."), end_after.unwrap()))
}

async fn open_stream(
    id: u32,
    host: String,
    port: u16,
    mut rx: mpsc::Receiver<QueuedChunk>,
    registration: WeakSender<QueuedChunk>,
    tx: Tx,
    reg: mpsc::Sender<Registration>,
    allow_hosts: Arc<Vec<String>>,
) {
    let (host, port) = resolve_srv(&host, port).await;
    if !host_allowed(&allow_hosts, &host) {
        close_and_unregister(&tx, &reg, id, REASON_BLOCKED, registration).await;
        return;
    }
    let sock = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(socket)) => socket,
        Ok(Err(e)) => {
            let reason = match e.kind() {
                std::io::ErrorKind::ConnectionRefused => REASON_REFUSED,
                std::io::ErrorKind::TimedOut => REASON_UNREACHABLE,
                _ => REASON_UNREACHABLE,
            };
            close_and_unregister(&tx, &reg, id, reason, registration).await;
            return;
        }
        Err(_) => {
            close_and_unregister(&tx, &reg, id, REASON_UNREACHABLE, registration).await;
            return;
        }
    };
    let _ = sock.set_nodelay(true);
    let (mut read, mut write) = sock.into_split();

    let mut up = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if write.write_all(&chunk.data).await.is_err() {
                return;
            }
        }
        let _ = write.shutdown().await;
    });

    let mut buf = vec![0u8; TCP_READ_BUFFER];
    let reason = loop {
        let read_result = tokio::select! {
            _ = &mut up => break REASON_VOLUNTARY,
            result = read.read(&mut buf) => result,
        };
        match read_result {
            Ok(0) => break REASON_VOLUNTARY,
            Ok(n) => {
                if tx
                    .send(Message::Binary(packet(DATA, id, &buf[..n])))
                    .await
                    .is_err()
                {
                    up.abort();
                    unregister(&reg, id, registration.clone()).await;
                    return;
                }
            }
            Err(_) => break REASON_NETWORK_ERROR,
        }
    };
    close_and_unregister(&tx, &reg, id, reason, registration).await;
    up.abort();
}

#[cfg(test)]
mod srv_tests {
    use super::{parse_srv, read_name, resolver_from};

    #[test]
    fn prefers_ipv4_nameserver_over_ipv6_first() {
        let txt = "search localdomain\nnameserver 2601:600:9200:3880::1\nnameserver 192.168.0.1\n";
        assert_eq!(resolver_from(txt).to_string(), "192.168.0.1:53");
        assert_eq!(resolver_from("search x\n").to_string(), "1.1.1.1:53");
        assert_eq!(resolver_from("nameserver ::1\n").to_string(), "[::1]:53");
    }

    fn name(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn push_srv(
        m: &mut Vec<u8>,
        owner_ptr: usize,
        prio: u16,
        weight: u16,
        port: u16,
        target: &[u8],
    ) {
        m.extend_from_slice(&(0xC000u16 | owner_ptr as u16).to_be_bytes());
        m.extend_from_slice(&33u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&300u32.to_be_bytes());
        m.extend_from_slice(&((6 + target.len()) as u16).to_be_bytes());
        m.extend_from_slice(&prio.to_be_bytes());
        m.extend_from_slice(&weight.to_be_bytes());
        m.extend_from_slice(&port.to_be_bytes());
        m.extend_from_slice(target);
    }

    fn header(ancount: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&0x1234u16.to_be_bytes());
        m.extend_from_slice(&0x8180u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&ancount.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        m
    }

    #[test]
    fn follows_compression_and_picks_lowest_priority() {
        let mut m = header(2);
        let qname_off = m.len();
        let mut hypixel_off = 0;
        for l in ["_minecraft", "_tcp", "hypixel", "net"] {
            if l == "hypixel" {
                hypixel_off = m.len();
            }
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&33u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());

        push_srv(&mut m, qname_off, 10, 5, 1111, &name("backup.example.net"));
        let mut mc = vec![2u8, b'm', b'c'];
        mc.extend_from_slice(&(0xC000u16 | hypixel_off as u16).to_be_bytes());
        push_srv(&mut m, qname_off, 0, 5, 25565, &mc);

        assert_eq!(parse_srv(&m), Some(("mc.hypixel.net".to_string(), 25565)));
    }

    #[test]
    fn root_target_means_no_service() {
        let mut m = header(1);
        for l in ["_minecraft", "_tcp", "nosrv", "test"] {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&33u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        push_srv(&mut m, 12, 0, 0, 25565, &[0u8]);
        assert_eq!(parse_srv(&m), None);
    }

    #[test]
    fn no_records_is_none() {
        let mut m = header(0);
        for l in ["_minecraft", "_tcp", "plain", "example"] {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&33u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(parse_srv(&m), None);
    }

    #[test]
    fn truncated_is_none_not_panic() {
        assert_eq!(parse_srv(&[0u8; 3]), None);
        assert_eq!(read_name(&[0xC0], 0), None);
    }
}

#[cfg(test)]
mod lan_ip_tests {
    use super::*;

    #[tokio::test]
    async fn undialable_candidates_fall_back_to_loopback() {
        let dead: Ipv4Addr = "198.51.100.7".parse().unwrap();
        assert_eq!(first_dialable(&[dead]).await, Ipv4Addr::LOCALHOST);
        assert_eq!(first_dialable(&[]).await, Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn first_dialable_candidate_wins_in_order() {
        let dead: Ipv4Addr = "198.51.100.7".parse().unwrap();
        assert_eq!(first_dialable(&[dead, Ipv4Addr::LOCALHOST]).await, Ipv4Addr::LOCALHOST);
    }

    #[tokio::test]
    async fn picked_address_is_always_dialable_here() {
        let ip = pick_lan_ip().await.unwrap();
        let probe = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = probe.local_addr().unwrap().port();
        assert!(tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((ip, port)))
            .await
            .is_ok_and(|r| r.is_ok()));
    }
}
