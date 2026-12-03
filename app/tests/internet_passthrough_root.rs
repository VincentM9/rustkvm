//! Needs root and a veth pair, so it is ignored by default:
//!
//! ```text
//! ip link add eth8 type veth peer name eth9 && ip link set eth9 up
//! cargo test -p rustkvm --test internet_passthrough_root -- --ignored
//! ```

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use rustkvm::config::types::InternetPassthroughConfig;
use rustkvm::internet_passthrough;
use tokio::net::UdpSocket;

fn discover(mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1;
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&[1, 2, 3, 4]);
    p[10] = 0x80;
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 1, 255]);
    p
}

/// Both ends of the veth live in this namespace, so the kernel would drop the
/// server's replies as martians; relax that for the duration of the test.
struct RelaxedReversePath(Vec<(String, String)>);

impl RelaxedReversePath {
    fn new() -> Self {
        let mut saved = Vec::new();
        for (scope, key, value) in [
            ("all", "rp_filter", "0"),
            ("eth9", "rp_filter", "0"),
            ("all", "accept_local", "1"),
            ("eth9", "accept_local", "1"),
        ] {
            let path = format!("/proc/sys/net/ipv4/conf/{scope}/{key}");
            if let Ok(old) = std::fs::read_to_string(&path) {
                saved.push((path.clone(), old.trim().to_string()));
                std::fs::write(&path, value).expect("write sysctl");
            }
        }
        Self(saved)
    }
}

impl Drop for RelaxedReversePath {
    fn drop(&mut self) {
        for (path, old) in self.0.iter().rev() {
            let _ = std::fs::write(path, old);
        }
    }
}

fn iptables(args: &[&str]) -> String {
    let out = std::process::Command::new("iptables")
        .args(["-w", "5"])
        .args(args)
        .output()
        .expect("iptables runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
#[ignore = "needs root and the veth pair eth8/eth9"]
async fn serves_a_target_and_cleans_up() {
    let forward_before = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").expect("read");
    let cfg = InternetPassthroughConfig {
        enabled: true,
        interface: "eth8".into(),
        address: "10.77.0.1".into(),
    };
    let _relaxed = RelaxedReversePath::new();
    internet_passthrough::apply(&cfg).await.expect("start");

    let forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").expect("read");
    assert_eq!(forward.trim(), "1");
    assert!(iptables(&["-t", "nat", "-S", "POSTROUTING"]).contains("RKVM_PT_NAT"));
    assert!(iptables(&["-S", "INPUT"]).contains("-i eth8 -j RKVM_PT_IN"));

    let client = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)).await.expect("bind");
    client.bind_device(Some(b"eth9")).expect("bind to eth9");
    client.set_broadcast(true).expect("broadcast");
    let mac = [2, 0, 0, 0, 0, 0x42];
    client
        .send_to(&discover(mac), SocketAddrV4::new(Ipv4Addr::BROADCAST, 67))
        .await
        .expect("send discover");
    let mut buf = [0u8; 1500];
    let (len, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("an offer arrives")
        .expect("recv");
    assert_eq!(buf[0], 2);
    assert_eq!(&buf[16..20], &[10, 77, 0, 100], "first pool address offered");
    assert!(len > 240);
    drop(client);

    internet_passthrough::shutdown().await;
    assert!(!iptables(&["-t", "nat", "-S"]).contains("RKVM_PT"));
    assert!(!iptables(&["-S"]).contains("RKVM_PT"));
    let forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").expect("read");
    assert_eq!(forward, forward_before);
}
