//! Shares the KVM's internet connection with the target machine over a spare
//! Ethernet port: the port gets a private /24, the target is served DHCP on it,
//! and its traffic is forwarded and masqueraded out through the upstream
//! connection. The KVM's own interface (`eth0`) is never reconfigured.

pub mod dhcp;
pub mod firewall;
pub mod netif;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::Serialize;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::types::InternetPassthroughConfig;

const PREFIX: u8 = 24;
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const SUPERVISE_PERIOD: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

struct Active {
    iface: String,
    subnet: String,
    cancel: CancellationToken,
    task: JoinHandle<()>,
    leases: dhcp::SharedLeases,
    previous_ip_forward: String,
}

static ACTIVE: Lazy<tokio::sync::Mutex<Option<Active>>> =
    Lazy::new(|| tokio::sync::Mutex::new(None));
static LAST_ERROR: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));

#[derive(Debug, Serialize)]
pub struct LeaseInfo {
    pub ip: String,
    pub mac: String,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub interface: String,
    pub address: String,
    pub interface_present: bool,
    pub cable_connected: bool,
    pub iptables_present: bool,
    pub leases: Vec<LeaseInfo>,
    pub error: Option<String>,
}

pub async fn status() -> Status {
    let cfg = crate::config::get_config_manager().get().await.internet_passthrough;
    let guard = ACTIVE.lock().await;
    let leases = guard
        .as_ref()
        .map(|a| {
            a.leases
                .lock()
                .active(Instant::now())
                .into_iter()
                .map(|l| LeaseInfo { ip: l.ip.to_string(), mac: dhcp::format_mac(&l.mac) })
                .collect()
        })
        .unwrap_or_default();
    Status {
        enabled: cfg.enabled,
        running: guard.is_some(),
        interface_present: netif::exists(&cfg.interface),
        cable_connected: netif::has_carrier(&cfg.interface),
        iptables_present: firewall::find_iptables().is_some(),
        interface: cfg.interface,
        address: cfg.address,
        leases,
        error: LAST_ERROR.lock().clone(),
    }
}

/// Brings the running state in line with `cfg`: stops any running instance
/// and starts a fresh one when enabled. On failure nothing is left half set up.
pub async fn apply(cfg: &InternetPassthroughConfig) -> Result<()> {
    let mut guard = ACTIVE.lock().await;
    if let Some(active) = guard.take() {
        stop(active).await;
    }
    *LAST_ERROR.lock() = None;
    if !cfg.enabled {
        return Ok(());
    }
    match start(cfg).await {
        Ok(active) => {
            *guard = Some(active);
            Ok(())
        }
        Err(e) => {
            let msg = format!("{e:#}");
            *LAST_ERROR.lock() = Some(msg);
            Err(e)
        }
    }
}

/// Startup hook: applies the saved configuration, never failing the boot.
pub async fn start_from_config() {
    let cfg = crate::config::get_config_manager().get().await.internet_passthrough;
    if !cfg.enabled {
        return;
    }
    if let Err(e) = apply(&cfg).await {
        warn!("Internet passthrough not started: {e:#}");
    }
}

pub async fn shutdown() {
    if let Some(active) = ACTIVE.lock().await.take() {
        stop(active).await;
    }
}

async fn start(cfg: &InternetPassthroughConfig) -> Result<Active> {
    if crate::failsafe::is_active() {
        bail!("internet passthrough is disabled while the device is in failsafe mode");
    }
    cfg.validate()?;
    let gateway = cfg.gateway()?;
    let iface = cfg.interface.as_str();
    if !netif::exists(iface) {
        bail!(
            "network interface '{iface}' does not exist; this board may have only one Ethernet port"
        );
    }
    if firewall::find_iptables().is_none() {
        bail!(
            "iptables is not installed in this firmware image; flash a firmware built with BR2_PACKAGE_IPTABLES=y"
        );
    }
    let subnet = firewall::subnet_of(gateway, PREFIX);
    if let Some((other, addr)) = overlapping_interface(gateway, iface) {
        bail!("{subnet} overlaps {other} ({addr}); choose a different address");
    }
    let routes = std::fs::read_to_string("/proc/net/route").context("reading the routing table")?;
    if let Some(why) = port_conflict(iface, gateway, &routes, &ipv4_addresses(iface)) {
        bail!("{why}");
    }

    release_from_dhcp_client(iface).await;
    netif::configure(iface, gateway, PREFIX)?;

    let previous_ip_forward = match enable_forwarding() {
        Ok(prev) => prev,
        Err(e) => {
            let _ = netif::clear_addr(iface);
            return Err(e);
        }
    };

    if let Err(e) = firewall::apply(iface, &subnet).await {
        restore_forwarding(&previous_ip_forward);
        let _ = netif::clear_addr(iface);
        return Err(e);
    }

    let socket = match dhcp::bind(iface).await {
        Ok(s) => s,
        Err(e) => {
            firewall::remove(iface, &subnet).await;
            restore_forwarding(&previous_ip_forward);
            let _ = netif::clear_addr(iface);
            return Err(e);
        }
    };

    let leases: dhcp::SharedLeases = Arc::new(Mutex::new(dhcp::LeaseTable::new(gateway)));
    let cancel = CancellationToken::new();
    let task =
        tokio::spawn(run(socket, iface.to_string(), gateway, leases.clone(), cancel.clone()));
    info!(iface, %gateway, %subnet, "internet passthrough started");
    Ok(Active { iface: iface.to_string(), subnet, cancel, task, leases, previous_ip_forward })
}

async fn run(
    socket: tokio::net::UdpSocket,
    iface: String,
    gateway: Ipv4Addr,
    leases: dhcp::SharedLeases,
    cancel: CancellationToken,
) {
    let serve = dhcp::serve(
        socket,
        gateway,
        netif::netmask(PREFIX),
        leases,
        || crate::network::get_network_state().dns_servers,
        cancel.clone(),
    );
    let supervise = async {
        let mut tick = tokio::time::interval(SUPERVISE_PERIOD);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tick.tick() => reassert_address(&iface, gateway).await,
            }
        }
    };
    tokio::join!(serve, supervise);
}

/// A DHCP client or another tool may have dropped the address; put it back.
async fn reassert_address(iface: &str, gateway: Ipv4Addr) {
    if interface_has_address(iface, gateway) {
        return;
    }
    warn!(iface, %gateway, "passthrough address went missing, restoring it");
    release_from_dhcp_client(iface).await;
    if let Err(e) = netif::configure(iface, gateway, PREFIX) {
        warn!("could not restore passthrough address: {e:#}");
    }
}

async fn stop(active: Active) {
    active.cancel.cancel();
    if tokio::time::timeout(STOP_TIMEOUT, active.task).await.is_err() {
        warn!("passthrough task did not stop in time");
    }
    firewall::remove(&active.iface, &active.subnet).await;
    restore_forwarding(&active.previous_ip_forward);
    if let Err(e) = netif::clear_addr(&active.iface) {
        warn!("could not clear {} address: {e:#}", active.iface);
    }
    hand_back_to_dhcp_client(&active.iface).await;
    info!(iface = %active.iface, "internet passthrough stopped");
}

fn enable_forwarding() -> Result<String> {
    let previous = std::fs::read_to_string(IP_FORWARD)
        .with_context(|| format!("reading {IP_FORWARD}"))?
        .trim()
        .to_string();
    std::fs::write(IP_FORWARD, "1").with_context(|| format!("enabling {IP_FORWARD}"))?;
    Ok(previous)
}

fn restore_forwarding(previous: &str) {
    if previous != "1"
        && let Err(e) = std::fs::write(IP_FORWARD, previous)
    {
        warn!("could not restore {IP_FORWARD}: {e}");
    }
}

fn dhcpcd_binary() -> Option<&'static str> {
    ["/usr/sbin/dhcpcd", "/sbin/dhcpcd", "/usr/bin/dhcpcd"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

/// dhcpcd manages every Ethernet port by default and would fight over the
/// address; ask it to let go of this one. Best effort: absent on dev setups.
async fn release_from_dhcp_client(iface: &str) {
    run_dhcpcd(&["-x", iface]).await;
}

async fn hand_back_to_dhcp_client(iface: &str) {
    run_dhcpcd(&[iface]).await;
}

async fn run_dhcpcd(args: &[&str]) {
    let Some(bin) = dhcpcd_binary() else { return };
    match tokio::process::Command::new(bin).args(args).output().await {
        Ok(out) if !out.status.success() => {
            tracing::debug!("dhcpcd {args:?}: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(_) => {}
        Err(e) => warn!("could not run dhcpcd {args:?}: {e}"),
    }
}

fn interface_has_address(iface: &str, addr: Ipv4Addr) -> bool {
    if_addrs::get_if_addrs().is_ok_and(|all| {
        all.iter()
            .any(|i| i.name == iface && matches!(&i.addr, if_addrs::IfAddr::V4(v) if v.ip == addr))
    })
}

/// First other interface whose IPv4 address lies inside the passthrough subnet.
fn overlapping_interface(gateway: Ipv4Addr, own_iface: &str) -> Option<(String, Ipv4Addr)> {
    let all = if_addrs::get_if_addrs().ok()?;
    all.iter().find_map(|i| match &i.addr {
        if_addrs::IfAddr::V4(v) if i.name != own_iface && in_same_subnet(gateway, v.ip) => {
            Some((i.name.clone(), v.ip))
        }
        _ => None,
    })
}

/// Why `iface` must not be taken over, or `None` when it is free to use.
/// Both dhcpcd and the uplink can sit on any port, so the name alone proves nothing.
pub fn port_conflict(
    iface: &str,
    gateway: Ipv4Addr,
    routes: &str,
    addrs: &[Ipv4Addr],
) -> Option<String> {
    let has_default_route = routes.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        cols.next() == Some(iface) && cols.next() == Some("00000000")
    });
    if has_default_route {
        return Some(format!(
            "{iface} carries the KVM's default route, so it is the uplink; \
             move the target to the other Ethernet port or choose another interface"
        ));
    }
    addrs.iter().find(|a| !in_same_subnet(gateway, **a) && !a.is_link_local()).map(|a| {
        format!(
            "{iface} already has the address {a} from another network; it looks connected to a \
             LAN with its own DHCP server, and sharing it would hand out addresses there"
        )
    })
}

fn ipv4_addresses(iface: &str) -> Vec<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .map(|all| {
            all.iter()
                .filter(|i| i.name == iface)
                .filter_map(|i| match &i.addr {
                    if_addrs::IfAddr::V4(v) => Some(v.ip),
                    if_addrs::IfAddr::V6(_) => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn in_same_subnet(gateway: Ipv4Addr, other: Ipv4Addr) -> bool {
    u32::from(gateway) & u32::from(netif::netmask(PREFIX))
        == u32::from(other) & u32::from(netif::netmask(PREFIX))
}
