use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use futures_util::{sink, stream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use webrtc::data_channel::{DataChannel, DataChannelEvent, RTCDataChannelState};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCIceServer, RTCPeerConnectionState, RTCSessionDescription,
};

use crate::wisp;

const CHANNEL_LABEL: &str = "socket-v1";
const CHUNK_PAYLOAD: usize = 16 * 1024 - 1;
const MAX_MESSAGE: usize = 2 * 1024 * 1024;
const GATHER_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone)]
struct Handler {
    opts: wisp::Options,
    gathered: mpsc::Sender<()>,
    opened: mpsc::Sender<()>,
    done: mpsc::Sender<()>,
    claimed: Arc<AtomicBool>,
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gathered.try_send(());
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if matches!(
            state,
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
        ) {
            let _ = self.done.try_send(());
        }
    }

    async fn on_data_channel(&self, channel: Arc<dyn DataChannel>) {
        let opts = self.opts.clone();
        let opened = self.opened.clone();
        let done = self.done.clone();
        let claimed = self.claimed.clone();
        tokio::spawn(async move {
            let valid = channel.label().await.as_deref() == Ok(CHANNEL_LABEL)
                && channel.protocol().await.as_deref() == Ok(CHANNEL_LABEL)
                && channel.ordered().await == Ok(true)
                && channel.max_packet_life_time().await == Ok(None)
                && channel.max_retransmits().await == Ok(None);
            if !valid || claimed.swap(true, Ordering::AcqRel) {
                let _ = channel.close().await;
                return;
            }

            let already_open = channel.ready_state().await == Ok(RTCDataChannelState::Open);
            if !already_open {
                loop {
                    match channel.poll().await {
                        Some(DataChannelEvent::OnOpen) => break,
                        Some(DataChannelEvent::OnClose | DataChannelEvent::OnError) | None => {
                            let _ = done.try_send(());
                            return;
                        }
                        _ => {}
                    }
                }
            }
            let _ = opened.try_send(());

            let incoming_channel = channel.clone();
            let incoming = stream::unfold(
                (incoming_channel, Vec::new(), None::<bool>),
                |(channel, mut assembled, mut text)| async move {
                    loop {
                        match channel.poll().await {
                            Some(DataChannelEvent::OnMessage(message)) => {
                                if message.is_string || message.data.is_empty() {
                                    return None;
                                }
                                let flags = message.data[0];
                                if flags & !0x03 != 0 {
                                    return None;
                                }
                                let this_text = flags & 0x01 != 0;
                                if text.is_some_and(|current| current != this_text) {
                                    return None;
                                }
                                text = Some(this_text);
                                let payload = &message.data[1..];
                                if assembled.len() + payload.len() > MAX_MESSAGE {
                                    return None;
                                }
                                assembled.extend_from_slice(payload);
                                if flags & 0x02 == 0 {
                                    continue;
                                }
                                let logical = if this_text {
                                    let value =
                                        String::from_utf8(std::mem::take(&mut assembled)).ok()?;
                                    Message::Text(value.into())
                                } else {
                                    Message::Binary(std::mem::take(&mut assembled).into())
                                };
                                text = None;
                                return Some((
                                    Ok::<Message, ()>(logical),
                                    (channel, assembled, text),
                                ));
                            }
                            Some(DataChannelEvent::OnClose | DataChannelEvent::OnError) | None => {
                                return None;
                            }
                            _ => {}
                        }
                    }
                },
            );

            let outgoing_channel = channel.clone();
            let outgoing = sink::unfold(outgoing_channel, |channel, message: Message| async move {
                let (text, data): (bool, Vec<u8>) = match message {
                    Message::Text(value) => (true, value.as_bytes().to_vec()),
                    Message::Binary(value) => (false, value.to_vec()),
                    Message::Close(_) => {
                        channel.close().await.map_err(|_| ())?;
                        return Ok::<Arc<dyn DataChannel>, ()>(channel);
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        return Ok::<Arc<dyn DataChannel>, ()>(channel)
                    }
                    _ => return Ok::<Arc<dyn DataChannel>, ()>(channel),
                };
                let chunks = data.len().max(1).div_ceil(CHUNK_PAYLOAD);
                for index in 0..chunks {
                    let start = index * CHUNK_PAYLOAD;
                    let end = (start + CHUNK_PAYLOAD).min(data.len());
                    let mut wire = BytesMut::with_capacity(1 + end.saturating_sub(start));
                    let final_chunk = index + 1 == chunks;
                    wire.extend_from_slice(&[(text as u8) | ((final_chunk as u8) << 1)]);
                    wire.extend_from_slice(&data[start..end]);
                    channel.send(wire).await.map_err(|_| ())?;
                }
                Ok::<Arc<dyn DataChannel>, ()>(channel)
            });

            wisp::serve_transport(incoming, outgoing, opts).await;
            let _ = channel.close().await;
            let _ = done.try_send(());
        });
    }
}

pub async fn answer(
    offer: RTCSessionDescription,
    opts: wisp::Options,
    ice_servers: Vec<RTCIceServer>,
) -> Result<RTCSessionDescription, String> {
    let (gathered_tx, mut gathered_rx) = mpsc::channel(1);
    let (opened_tx, mut opened_rx) = mpsc::channel(1);
    let (done_tx, mut done_rx) = mpsc::channel(1);
    let udp_addrs = ice_udp_addrs(opts.public_ip, opts.peer);
    let handler = Arc::new(Handler {
        opts,
        gathered: gathered_tx,
        opened: opened_tx,
        done: done_tx,
        claimed: Arc::new(AtomicBool::new(false)),
    });
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(ice_servers)
        .build();
    let peer = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_handler(handler)
        .with_udp_addrs(udp_addrs)
        .with_data_channel_send_buffer_limit(256 * 1024)
        .build()
        .await
        .map_err(|error| format!("cannot create peer connection: {error}"))?;
    peer.set_remote_description(offer)
        .await
        .map_err(|error| format!("invalid offer: {error}"))?;
    let answer = peer
        .create_answer(None)
        .await
        .map_err(|error| format!("cannot create answer: {error}"))?;
    peer.set_local_description(answer)
        .await
        .map_err(|error| format!("cannot gather candidates: {error}"))?;
    match timeout(GATHER_TIMEOUT, gathered_rx.recv()).await {
        Ok(Some(())) => {}
        Ok(None) => return Err("ICE gathering stopped".to_string()),
        Err(_) => return Err("ICE gathering timed out".to_string()),
    }
    let answer = peer
        .local_description()
        .await
        .ok_or_else(|| "ICE answer is missing".to_string())?;

    tokio::spawn(async move {
        if matches!(timeout(OPEN_TIMEOUT, opened_rx.recv()).await, Ok(Some(()))) {
            let _ = done_rx.recv().await;
        }
        let _ = peer.close().await;
    });
    Ok(answer)
}

fn ice_udp_addrs(public_ip: Option<IpAddr>, peer: IpAddr) -> Vec<String> {
    match public_ip {
        Some(IpAddr::V4(ip)) => vec![format!("{ip}:0")],
        Some(IpAddr::V6(ip)) => vec![format!("[{ip}]:0")],
        None => {
            let mut addrs = Vec::with_capacity(4);
            if peer.is_loopback() {
                addrs.push("127.0.0.1:0".to_string());
            }
            if let Some(ip) = wisp::local_lan_ip() {
                addrs.push(format!("{ip}:0"));
            }
            addrs.push("0.0.0.0:0".to_string());
            addrs.push("[::]:0".to_string());
            addrs
        }
    }
}
