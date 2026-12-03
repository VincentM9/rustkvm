use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const HEADER_LEN: usize = 236;
const MIN_PACKET: usize = HEADER_LEN + MAGIC_COOKIE.len();

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_BROADCAST: u8 = 28;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_RENEWAL_TIME: u8 = 58;
const OPT_REBINDING_TIME: u8 = 59;
const OPT_END: u8 = 255;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const DECLINE: u8 = 4;
const ACK: u8 = 5;
const NAK: u8 = 6;
const RELEASE: u8 = 7;

pub const LEASE_SECS: u32 = 3600;
pub const POOL_FIRST_HOST: u8 = 100;
pub const POOL_LAST_HOST: u8 = 199;

/// Handed out when the device has no usable upstream resolver of its own.
const FALLBACK_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub kind: u8,
    pub xid: [u8; 4],
    pub flags: [u8; 2],
    pub ciaddr: Ipv4Addr,
    pub mac: [u8; 6],
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
}

/// Parses a client-to-server BOOTP/DHCP packet; `None` for anything that is
/// not an Ethernet DHCP request this server should look at.
pub fn parse_request(buf: &[u8]) -> Option<Request> {
    if buf.len() < MIN_PACKET || buf[0] != 1 || buf[1] != 1 || buf[2] != 6 {
        return None;
    }
    if buf[HEADER_LEN..MIN_PACKET] != MAGIC_COOKIE {
        return None;
    }
    let mut req = Request {
        kind: 0,
        xid: buf[4..8].try_into().ok()?,
        flags: buf[10..12].try_into().ok()?,
        ciaddr: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        mac: buf[28..34].try_into().ok()?,
        requested_ip: None,
        server_id: None,
    };

    let mut opts = &buf[MIN_PACKET..];
    while let Some((&code, rest)) = opts.split_first() {
        match code {
            0 => opts = rest,
            OPT_END => break,
            _ => {
                let (&len, rest) = rest.split_first()?;
                let len = usize::from(len);
                if rest.len() < len {
                    return None;
                }
                let value = &rest[..len];
                match (code, value) {
                    (OPT_MESSAGE_TYPE, [kind]) => req.kind = *kind,
                    (OPT_REQUESTED_IP, [a, b, c, d]) => {
                        req.requested_ip = Some(Ipv4Addr::new(*a, *b, *c, *d));
                    }
                    (OPT_SERVER_ID, [a, b, c, d]) => {
                        req.server_id = Some(Ipv4Addr::new(*a, *b, *c, *d));
                    }
                    _ => {}
                }
                opts = &rest[len..];
            }
        }
    }
    (req.kind != 0).then_some(req)
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub kind: u8,
    pub yiaddr: Ipv4Addr,
}

/// Network parameters the server announces to its client.
#[derive(Debug, Clone)]
pub struct Params {
    pub gateway: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
}

impl Params {
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.gateway) | !u32::from(self.netmask))
    }
}

pub fn encode_reply(req: &Request, reply: &Reply, params: &Params) -> Vec<u8> {
    let mut out = vec![0u8; MIN_PACKET];
    out[0] = 2;
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&req.xid);
    out[10..12].copy_from_slice(&req.flags);
    out[12..16].copy_from_slice(&req.ciaddr.octets());
    out[16..20].copy_from_slice(&reply.yiaddr.octets());
    out[20..24].copy_from_slice(&params.gateway.octets());
    out[28..34].copy_from_slice(&req.mac);
    out[HEADER_LEN..MIN_PACKET].copy_from_slice(&MAGIC_COOKIE);

    let mut opt = |code: u8, value: &[u8]| {
        out.push(code);
        out.push(value.len() as u8);
        out.extend_from_slice(value);
    };
    opt(OPT_MESSAGE_TYPE, &[reply.kind]);
    opt(OPT_SERVER_ID, &params.gateway.octets());
    if reply.kind != NAK {
        opt(OPT_LEASE_TIME, &LEASE_SECS.to_be_bytes());
        opt(OPT_RENEWAL_TIME, &(LEASE_SECS / 2).to_be_bytes());
        opt(OPT_REBINDING_TIME, &(LEASE_SECS / 8 * 7).to_be_bytes());
        opt(OPT_SUBNET_MASK, &params.netmask.octets());
        opt(OPT_ROUTER, &params.gateway.octets());
        opt(OPT_BROADCAST, &params.broadcast().octets());
        if !params.dns.is_empty() {
            let dns: Vec<u8> = params.dns.iter().flat_map(|d| d.octets()).collect();
            opt(OPT_DNS, &dns);
        }
    }
    out.push(OPT_END);
    out
}

/// Resolvers worth handing to the target: the device's own upstream servers,
/// minus loopback stubs it cannot reach, or public ones if none remain.
pub fn dns_for_target(upstream: &[String]) -> Vec<Ipv4Addr> {
    let mut dns: Vec<Ipv4Addr> = Vec::new();
    for server in upstream {
        if let Ok(ip) = server.parse::<Ipv4Addr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !dns.contains(&ip)
        {
            dns.push(ip);
        }
    }
    dns.truncate(3);
    if dns.is_empty() { FALLBACK_DNS.to_vec() } else { dns }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

struct Entry {
    ip: Ipv4Addr,
    expires: Instant,
}

/// In-memory lease table for one /24 with a fixed pool.
pub struct LeaseTable {
    network: [u8; 3],
    leases: HashMap<[u8; 6], Entry>,
}

impl LeaseTable {
    pub fn new(gateway: Ipv4Addr) -> Self {
        let o = gateway.octets();
        Self { network: [o[0], o[1], o[2]], leases: HashMap::new() }
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[..3] == self.network && (POOL_FIRST_HOST..=POOL_LAST_HOST).contains(&o[3])
    }

    fn taken_by_other(&self, ip: Ipv4Addr, mac: &[u8; 6], now: Instant) -> bool {
        self.leases.iter().any(|(m, e)| m != mac && e.ip == ip && e.expires > now)
    }

    fn pick(&self, req: &Request, now: Instant) -> Option<Ipv4Addr> {
        if let Some(e) = self.leases.get(&req.mac)
            && e.expires > now
        {
            return Some(e.ip);
        }
        let wanted = req.requested_ip.filter(|ip| self.in_pool(*ip));
        if let Some(ip) = wanted
            && !self.taken_by_other(ip, &req.mac, now)
        {
            return Some(ip);
        }
        (POOL_FIRST_HOST..=POOL_LAST_HOST)
            .map(|h| Ipv4Addr::new(self.network[0], self.network[1], self.network[2], h))
            .find(|ip| !self.taken_by_other(*ip, &req.mac, now))
    }

    /// Decides the answer to `req`, recording a lease when one is confirmed.
    pub fn handle(&mut self, req: &Request, own_addr: Ipv4Addr, now: Instant) -> Option<Reply> {
        match req.kind {
            DISCOVER => {
                let ip = self.pick(req, now)?;
                Some(Reply { kind: OFFER, yiaddr: ip })
            }
            REQUEST => {
                if req.server_id.is_some_and(|id| id != own_addr) {
                    return None;
                }
                let wanted = req
                    .requested_ip
                    .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));
                let Some(ip) = wanted else {
                    return Some(Reply { kind: NAK, yiaddr: Ipv4Addr::UNSPECIFIED });
                };
                if !self.in_pool(ip) || self.taken_by_other(ip, &req.mac, now) {
                    return Some(Reply { kind: NAK, yiaddr: Ipv4Addr::UNSPECIFIED });
                }
                let expires = now + Duration::from_secs(u64::from(LEASE_SECS));
                self.leases.insert(req.mac, Entry { ip, expires });
                Some(Reply { kind: ACK, yiaddr: ip })
            }
            RELEASE | DECLINE => {
                self.leases.remove(&req.mac);
                None
            }
            _ => None,
        }
    }

    pub fn active(&self, now: Instant) -> Vec<Lease> {
        let mut out: Vec<Lease> = self
            .leases
            .iter()
            .filter(|(_, e)| e.expires > now)
            .map(|(mac, e)| Lease { ip: e.ip, mac: *mac })
            .collect();
        out.sort_by_key(|l| l.ip);
        out
    }
}

pub type SharedLeases = Arc<Mutex<LeaseTable>>;

pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Opens the DHCP server socket on `iface`, failing here rather than inside the
/// serving task so the caller can report it.
pub async fn bind(iface: &str) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SERVER_PORT))
        .await
        .context("binding the DHCP server port (is another DHCP server running?)")?;
    socket.bind_device(Some(iface.as_bytes())).with_context(|| format!("binding to {iface}"))?;
    socket.set_broadcast(true).context("enabling broadcast")?;
    Ok(socket)
}

/// Serves DHCP on `socket` until `cancel` fires. `upstream_dns` is called per
/// reply so a resolver change upstream reaches the target at its next renewal.
pub async fn serve(
    socket: UdpSocket,
    gateway: Ipv4Addr,
    netmask: Ipv4Addr,
    leases: SharedLeases,
    upstream_dns: impl Fn() -> Vec<String> + Send + 'static,
    cancel: CancellationToken,
) {
    info!(%gateway, "DHCP server listening for the target machine");

    let mut buf = [0u8; 1500];
    loop {
        let len = tokio::select! {
            _ = cancel.cancelled() => return,
            r = socket.recv_from(&mut buf) => match r {
                Ok((len, _)) => len,
                Err(e) => {
                    warn!("DHCP receive failed: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            },
        };
        let Some(req) = parse_request(&buf[..len]) else { continue };
        let params = Params { gateway, netmask, dns: dns_for_target(&upstream_dns()) };
        let reply = leases.lock().handle(&req, gateway, Instant::now());
        let Some(reply) = reply else { continue };
        debug!(mac = %format_mac(&req.mac), kind = reply.kind, ip = %reply.yiaddr, "DHCP reply");

        let dest = if req.ciaddr.is_unspecified() || reply.kind == NAK {
            Ipv4Addr::BROADCAST
        } else {
            req.ciaddr
        };
        let packet = encode_reply(&req, &reply, &params);
        if let Err(e) = socket.send_to(&packet, SocketAddrV4::new(dest, CLIENT_PORT)).await {
            warn!("DHCP reply to {} failed: {e}", format_mac(&req.mac));
        }
    }
}
