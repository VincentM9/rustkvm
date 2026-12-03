use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use rustix::net::{AddressFamily, SocketType, socket};

const IFNAMSIZ: usize = 16;
const IFREQ_DATA: usize = 24;
const IFF_UP: i16 = 0x1;

/// `struct ifreq` as the kernel lays it out: a name followed by a 24-byte union.
#[repr(C)]
struct IfReq {
    name: [u8; IFNAMSIZ],
    data: [u8; IFREQ_DATA],
}

impl IfReq {
    fn new(iface: &str) -> Result<Self> {
        let bytes = iface.as_bytes();
        if bytes.is_empty() || bytes.len() >= IFNAMSIZ {
            bail!("interface name '{iface}' must be 1-15 bytes");
        }
        let mut name = [0u8; IFNAMSIZ];
        name[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { name, data: [0; IFREQ_DATA] })
    }

    fn with_addr(iface: &str, addr: Ipv4Addr) -> Result<Self> {
        let mut req = Self::new(iface)?;
        req.data[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        req.data[4..8].copy_from_slice(&addr.octets());
        Ok(req)
    }

    fn flags(&self) -> i16 {
        i16::from_ne_bytes([self.data[0], self.data[1]])
    }

    fn set_flags(&mut self, flags: i16) {
        self.data[..2].copy_from_slice(&flags.to_ne_bytes());
    }
}

pub fn netmask(prefix: u8) -> Ipv4Addr {
    let bits = u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0);
    Ipv4Addr::from(bits)
}

fn ioctl(sock: &impl AsRawFd, request: libc::Ioctl, req: &mut IfReq, what: &str) -> Result<()> {
    // SAFETY: `req` is a live, correctly sized `struct ifreq` and the kernel
    // only reads or writes within it for these interface ioctls.
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), request, std::ptr::from_mut(req)) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| what.to_string());
    }
    Ok(())
}

/// Assigns `addr`/`prefix` to `iface` and brings the link up. Replaces the
/// primary IPv4 address; the interface must already exist.
pub fn configure(iface: &str, addr: Ipv4Addr, prefix: u8) -> Result<()> {
    let sock = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .context("opening a configuration socket")?;

    let mut req = IfReq::with_addr(iface, addr)?;
    ioctl(&sock, libc::SIOCSIFADDR, &mut req, &format!("setting {addr} on {iface}"))?;

    let mut req = IfReq::with_addr(iface, netmask(prefix))?;
    ioctl(&sock, libc::SIOCSIFNETMASK, &mut req, &format!("setting netmask on {iface}"))?;

    let mut req = IfReq::new(iface)?;
    ioctl(&sock, libc::SIOCGIFFLAGS, &mut req, &format!("reading flags of {iface}"))?;
    let flags = req.flags() | IFF_UP;
    req.set_flags(flags);
    ioctl(&sock, libc::SIOCSIFFLAGS, &mut req, &format!("bringing {iface} up"))
}

/// Removes the primary IPv4 address from `iface` (leaves the link as it is).
pub fn clear_addr(iface: &str) -> Result<()> {
    let sock = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .context("opening a configuration socket")?;
    let mut req = IfReq::with_addr(iface, Ipv4Addr::UNSPECIFIED)?;
    ioctl(&sock, libc::SIOCSIFADDR, &mut req, &format!("clearing address of {iface}"))
}

pub fn exists(iface: &str) -> bool {
    sysfs(iface, "").is_dir()
}

/// Whether a cable with a live link partner is plugged into `iface`.
pub fn has_carrier(iface: &str) -> bool {
    std::fs::read_to_string(sysfs(iface, "carrier")).map(|s| s.trim() == "1").unwrap_or(false)
}

pub fn mac_address(iface: &str) -> Option<String> {
    std::fs::read_to_string(sysfs(iface, "address")).ok().map(|s| s.trim().to_string())
}

fn sysfs(iface: &str, leaf: &str) -> PathBuf {
    let base = PathBuf::from("/sys/class/net").join(iface);
    if leaf.is_empty() { base } else { base.join(leaf) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netmask_for_common_prefixes() {
        assert_eq!(netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(netmask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(netmask(32), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(netmask(0), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn ifreq_rejects_bad_names() {
        assert!(IfReq::new("").is_err());
        assert!(IfReq::new("a-name-that-is-too-long").is_err());
        assert!(IfReq::new("eth1").is_ok());
    }

    #[test]
    fn ifreq_encodes_address() {
        let req = IfReq::with_addr("eth1", Ipv4Addr::new(10, 77, 0, 1)).unwrap();
        assert_eq!(&req.name[..5], b"eth1\0");
        assert_eq!(req.data[..2], (libc::AF_INET as u16).to_ne_bytes());
        assert_eq!(req.data[4..8], [10, 77, 0, 1]);
    }
}
