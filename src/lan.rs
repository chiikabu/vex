use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
pub const PORT: u16 = 4445;
const TTL: Duration = Duration::from_secs(6);

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub addr: Ipv4Addr,
    pub port: u16,
    pub seen: Instant,
}

#[derive(Default)]
pub struct Registry {
    entries: Mutex<HashMap<(Ipv4Addr, u16), Entry>>,
    hosted: Mutex<HashMap<(Ipv4Addr, u16), (Entry, IpAddr)>>,
}

pub(crate) struct HostedRegistration {
    registry: Arc<Registry>,
    key: (Ipv4Addr, u16),
}

impl Drop for HostedRegistration {
    fn drop(&mut self) {
        let mut entries = self.registry.entries.lock().unwrap();
        self.registry.hosted.lock().unwrap().remove(&self.key);
        entries.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_listing_uses_owner_network_and_outlives_beacon_ttl() {
        let registry = Arc::new(Registry::default());
        let owner: IpAddr = "203.0.113.10".parse().unwrap();
        let stranger: IpAddr = "198.51.100.20".parse().unwrap();
        let entry = Entry {
            name: "Private world".into(),
            addr: "192.0.2.5".parse().unwrap(),
            port: 25565,
            seen: Instant::now() - TTL * 2,
        };
        let registration = registry.register_host(entry.clone(), owner);
        registry.insert(Entry { seen: Instant::now(), ..entry });
        assert_eq!(registry.visible_to(owner, 24, None).len(), 1);
        assert_eq!(registry.visible_to("::ffff:203.0.113.10".parse().unwrap(), 24, None).len(), 1);
        assert!(registry.visible_to(stranger, 24, Some(stranger)).is_empty());
        assert_eq!(registry.len(), 1);
        drop(registration);
        assert!(registry.visible_to(owner, 24, None).is_empty());
        assert_eq!(registry.len(), 0);
        let ipv6: IpAddr = "2001:db8::10".parse().unwrap();
        let _ipv6_registration = registry.register_host(Entry {
            name: "IPv6 owner".into(), addr: "192.0.2.5".parse().unwrap(),
            port: 25566, seen: Instant::now(),
        }, ipv6);
        assert_eq!(registry.visible_to(ipv6, 24, None).len(), 1);
        assert!(registry.visible_to("2001:db8::20".parse().unwrap(), 24, None).is_empty());
    }
}

impl Registry {
    pub(crate) fn register_host(self: &Arc<Self>, entry: Entry, owner: IpAddr) -> HostedRegistration {
        let key = (entry.addr, entry.port);
        self.hosted.lock().unwrap().insert(key, (entry, owner));
        HostedRegistration { registry: self.clone(), key }
    }

    pub fn insert(&self, e: Entry) {
        let mut m = self.entries.lock().unwrap();
        m.retain(|_, v| v.seen.elapsed() < TTL);
        m.insert((e.addr, e.port), e);
    }

    pub fn visible_to(&self, client: IpAddr, prefix: u8, public_ip: Option<IpAddr>) -> Vec<Entry> {
        let mut m = self.entries.lock().unwrap();
        m.retain(|_, v| v.seen.elapsed() < TTL);
        let hosted = self.hosted.lock().unwrap();
        let mut out: Vec<Entry> = m
            .values()
            .filter(|e| !hosted.contains_key(&(e.addr, e.port)))
            .filter(|e| visible(client, IpAddr::V4(e.addr), prefix, public_ip))
            .cloned()
            .collect();
        out.extend(hosted.values()
            .filter(|(_, owner)| unmap(client) == unmap(*owner)
                || visible(client, *owner, prefix, Some(*owner)))
            .map(|(entry, _)| entry.clone()));
        out.sort_by_key(|e| e.seen);
        out.reverse();
        out
    }

    pub fn len(&self) -> usize {
        let entries = self.entries.lock().unwrap();
        let hosted = self.hosted.lock().unwrap();
        hosted.len() + entries.keys().filter(|key| !hosted.contains_key(key)).count()
    }
}

pub fn parse_announcement(msg: &str) -> Option<(String, u16)> {
    let name = between(msg, "[MOTD]", "[/MOTD]")?.trim().to_string();
    let ad = between(msg, "[AD]", "[/AD]")?.trim();
    let port = ad.rsplit(':').next()?.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((name, port))
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(&s[start..end])
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn is_private_v4(a: Ipv4Addr) -> bool {
    a.is_private() || a.is_link_local() || a.is_loopback()
}

pub fn visible(client: IpAddr, announcer: IpAddr, prefix: u8, public_ip: Option<IpAddr>) -> bool {
    let client = unmap(client);
    let announcer = unmap(announcer);
    if client.is_loopback() {
        return true;
    }
    match (client, announcer) {
        (IpAddr::V4(c), IpAddr::V4(a)) => {
            if a.is_loopback() {
                return false;
            }
            if is_private_v4(c) && is_private_v4(a) {
                return same_subnet(c, a, prefix);
            }
            match public_ip.map(unmap) {
                Some(p) => p == IpAddr::V4(c),
                None => false,
            }
        }
        _ => false,
    }
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let prefix = prefix.min(32);
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix as u32);
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

pub async fn listen(registry: Arc<Registry>, ifaces: Vec<Ipv4Addr>) -> std::io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT)).into())?;

    let joins = if ifaces.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        ifaces
    };
    let mut joined = 0usize;
    for iface in &joins {
        match sock.join_multicast_v4(&GROUP, iface) {
            Ok(()) => joined += 1,
            Err(e) => eprintln!("lan: join {GROUP} on {iface} failed: {e}"),
        }
    }
    if joined == 0 {
        return Err(std::io::Error::other("no multicast interface joined"));
    }
    sock.set_nonblocking(true)?;

    let sock = tokio::net::UdpSocket::from_std(sock.into())?;
    let mut buf = [0u8; 1024];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let IpAddr::V4(addr) = unmap(from.ip()) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        if let Some((name, port)) = parse_announcement(text) {
            registry.insert(Entry {
                name,
                addr,
                port,
                seen: Instant::now(),
            });
        }
    }
}
