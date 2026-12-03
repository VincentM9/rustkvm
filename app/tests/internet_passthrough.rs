use std::net::Ipv4Addr;
use std::time::Instant;

use rustkvm::config::Config;
use rustkvm::config::types::InternetPassthroughConfig;
use rustkvm::internet_passthrough::dhcp::{
    LeaseTable, Params, Reply, Request, dns_for_target, encode_reply, parse_request,
};
use rustkvm::internet_passthrough::firewall::{setup_rules, subnet_of, teardown_rules};
use rustkvm::internet_passthrough::{in_same_subnet, port_conflict};

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);

fn packet(kind: u8, mac: [u8; 6], extra: &[&[u8]]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1;
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, kind]);
    for opt in extra {
        p.extend_from_slice(opt);
    }
    p.push(255);
    p
}

fn request(kind: u8, mac: [u8; 6], extra: &[&[u8]]) -> Request {
    parse_request(&packet(kind, mac, extra)).expect("valid DHCP packet")
}

fn options(reply: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = &reply[240..];
    while let Some((&code, tail)) = rest.split_first() {
        if code == 255 {
            break;
        }
        let len = usize::from(tail[0]);
        out.push((code, tail[1..=len].to_vec()));
        rest = &tail[1 + len..];
    }
    out
}

const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

#[test]
fn rejects_non_dhcp_packets() {
    assert!(parse_request(&[]).is_none());
    assert!(parse_request(&[0u8; 300]).is_none());
    let mut reply_op = packet(1, MAC_A, &[]);
    reply_op[0] = 2;
    assert!(parse_request(&reply_op).is_none());
    let mut bad_cookie = packet(1, MAC_A, &[]);
    bad_cookie[236] = 0;
    assert!(parse_request(&bad_cookie).is_none());
    let mut truncated_option = packet(1, MAC_A, &[]);
    truncated_option.truncate(truncated_option.len() - 1);
    truncated_option.extend_from_slice(&[50, 4, 10]);
    assert!(parse_request(&truncated_option).is_none());
}

#[test]
fn parses_request_fields() {
    let req = request(3, MAC_A, &[&[50, 4, 10, 77, 0, 150], &[54, 4, 10, 77, 0, 1]]);
    assert_eq!(req.kind, 3);
    assert_eq!(req.mac, MAC_A);
    assert_eq!(req.xid, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(req.requested_ip, Some(Ipv4Addr::new(10, 77, 0, 150)));
    assert_eq!(req.server_id, Some(GATEWAY));
}

#[test]
fn discover_request_cycle_leases_from_the_pool() {
    let mut table = LeaseTable::new(GATEWAY);
    let now = Instant::now();

    let offer = table.handle(&request(1, MAC_A, &[]), GATEWAY, now).expect("offer");
    assert_eq!(offer.kind, 2);
    assert_eq!(offer.yiaddr, Ipv4Addr::new(10, 77, 0, 100));
    assert!(table.active(now).is_empty(), "an offer alone is not a lease");

    let wanted = [50, 4, 10, 77, 0, 100];
    let ack = table.handle(&request(3, MAC_A, &[&wanted, &[54, 4, 10, 77, 0, 1]]), GATEWAY, now);
    let ack = ack.expect("ack");
    assert_eq!((ack.kind, ack.yiaddr), (5, Ipv4Addr::new(10, 77, 0, 100)));
    assert_eq!(table.active(now).len(), 1);

    let second = table.handle(&request(1, MAC_B, &[]), GATEWAY, now).expect("offer");
    assert_eq!(second.yiaddr, Ipv4Addr::new(10, 77, 0, 101));
}

#[test]
fn known_client_keeps_its_address() {
    let mut table = LeaseTable::new(GATEWAY);
    let now = Instant::now();
    let wanted = [50, 4, 10, 77, 0, 142];
    let ack = table.handle(&request(3, MAC_A, &[&wanted]), GATEWAY, now).expect("ack");
    assert_eq!(ack.yiaddr, Ipv4Addr::new(10, 77, 0, 142));
    let offer = table.handle(&request(1, MAC_A, &[]), GATEWAY, now).expect("offer");
    assert_eq!(offer.yiaddr, Ipv4Addr::new(10, 77, 0, 142));
}

#[test]
fn request_outside_pool_or_taken_is_refused() {
    let mut table = LeaseTable::new(GATEWAY);
    let now = Instant::now();
    let outside = [50, 4, 192, 168, 1, 5];
    let nak = table.handle(&request(3, MAC_A, &[&outside]), GATEWAY, now).expect("nak");
    assert_eq!(nak.kind, 6);

    let gateway_ip = [50, 4, 10, 77, 0, 1];
    let nak = table.handle(&request(3, MAC_A, &[&gateway_ip]), GATEWAY, now).expect("nak");
    assert_eq!(nak.kind, 6);

    let mine = [50, 4, 10, 77, 0, 120];
    table.handle(&request(3, MAC_A, &[&mine]), GATEWAY, now).expect("ack");
    let nak = table.handle(&request(3, MAC_B, &[&mine]), GATEWAY, now).expect("nak");
    assert_eq!(nak.kind, 6, "another client's address must be refused");

    let no_address = table.handle(&request(3, MAC_B, &[]), GATEWAY, now).expect("nak");
    assert_eq!(no_address.kind, 6);
}

#[test]
fn requests_for_another_server_are_ignored() {
    let mut table = LeaseTable::new(GATEWAY);
    let other = [54, 4, 10, 77, 0, 2];
    let wanted = [50, 4, 10, 77, 0, 100];
    assert!(
        table.handle(&request(3, MAC_A, &[&wanted, &other]), GATEWAY, Instant::now()).is_none()
    );
}

#[test]
fn release_frees_the_address() {
    let mut table = LeaseTable::new(GATEWAY);
    let now = Instant::now();
    let wanted = [50, 4, 10, 77, 0, 100];
    table.handle(&request(3, MAC_A, &[&wanted]), GATEWAY, now).expect("ack");
    assert!(table.handle(&request(7, MAC_A, &[]), GATEWAY, now).is_none());
    assert!(table.active(now).is_empty());
    let offer = table.handle(&request(1, MAC_B, &[]), GATEWAY, now).expect("offer");
    assert_eq!(offer.yiaddr, Ipv4Addr::new(10, 77, 0, 100));
}

#[test]
fn pool_exhaustion_gives_no_offer() {
    let mut table = LeaseTable::new(GATEWAY);
    let now = Instant::now();
    for host in 100..=199u8 {
        let mac = [2, 0, 0, 0, 1, host];
        let wanted = [50, 4, 10, 77, 0, host];
        table.handle(&request(3, mac, &[&wanted]), GATEWAY, now).expect("ack");
    }
    assert!(table.handle(&request(1, MAC_A, &[]), GATEWAY, now).is_none());
}

#[test]
fn reply_carries_network_parameters() {
    let req = request(1, MAC_A, &[]);
    let params = Params {
        gateway: GATEWAY,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
    };
    let reply = Reply { kind: 2, yiaddr: Ipv4Addr::new(10, 77, 0, 100) };
    let bytes = encode_reply(&req, &reply, &params);

    assert_eq!(bytes[0], 2, "BOOTREPLY");
    assert_eq!(&bytes[4..8], &req.xid);
    assert_eq!(&bytes[16..20], &[10, 77, 0, 100]);
    assert_eq!(&bytes[28..34], &MAC_A);
    assert_eq!(&bytes[236..240], &[99, 130, 83, 99]);

    let opts = options(&bytes);
    let get = |code: u8| opts.iter().find(|(c, _)| *c == code).map(|(_, v)| v.clone());
    assert_eq!(get(53), Some(vec![2]));
    assert_eq!(get(54), Some(vec![10, 77, 0, 1]));
    assert_eq!(get(1), Some(vec![255, 255, 255, 0]));
    assert_eq!(get(3), Some(vec![10, 77, 0, 1]));
    assert_eq!(get(6), Some(vec![192, 168, 1, 1]));
    assert_eq!(get(28), Some(vec![10, 77, 0, 255]));
    assert_eq!(get(51), Some(3600u32.to_be_bytes().to_vec()));
}

#[test]
fn nak_carries_no_network_parameters() {
    let req = request(3, MAC_A, &[]);
    let params = Params { gateway: GATEWAY, netmask: Ipv4Addr::new(255, 255, 255, 0), dns: vec![] };
    let reply = Reply { kind: 6, yiaddr: Ipv4Addr::UNSPECIFIED };
    let opts = options(&encode_reply(&req, &reply, &params));
    let codes: Vec<u8> = opts.iter().map(|(c, _)| *c).collect();
    assert_eq!(codes, vec![53, 54]);
}

#[test]
fn dns_skips_unreachable_local_resolvers() {
    let upstream = ["127.0.0.53", "192.168.1.1", "192.168.1.1", "fe80::1", "9.9.9.9"]
        .map(String::from)
        .to_vec();
    assert_eq!(
        dns_for_target(&upstream),
        vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
    );
    let stub_only = vec!["127.0.0.1".to_string()];
    assert_eq!(
        dns_for_target(&stub_only),
        vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
    );
    assert_eq!(dns_for_target(&[]).len(), 2);
}

#[test]
fn subnet_is_the_network_address() {
    assert_eq!(subnet_of(GATEWAY, 24), "10.77.0.0/24");
    assert_eq!(subnet_of(Ipv4Addr::new(192, 168, 5, 77), 24), "192.168.5.0/24");
}

#[test]
fn overlap_detection_uses_the_slash_24() {
    assert!(in_same_subnet(GATEWAY, Ipv4Addr::new(10, 77, 0, 200)));
    assert!(!in_same_subnet(GATEWAY, Ipv4Addr::new(10, 77, 1, 1)));
    assert!(!in_same_subnet(GATEWAY, Ipv4Addr::new(192, 168, 1, 10)));
}

#[test]
fn firewall_rules_are_scoped_to_the_passthrough_port() {
    let setup = setup_rules("eth1", "10.77.0.0/24");
    let joined: Vec<String> = setup.iter().map(|r| r.join(" ")).collect();

    assert!(joined.iter().any(|r| r.contains("-I INPUT 1 -i eth1 -j RKVM_PT_IN")));
    assert!(joined.iter().any(|r| r.contains("-A RKVM_PT_IN -j DROP")), "target is walled off");
    assert!(joined.iter().any(|r| r.contains("-p udp --dport 67 -j ACCEPT")));
    assert!(joined.iter().any(|r| r.contains("-A RKVM_PT_NAT -j MASQUERADE")));
    assert!(joined.iter().any(|r| r.contains("-s 10.77.0.0/24 ! -o eth1 -j RKVM_PT_NAT")));
    assert!(
        joined.iter().all(|r| !r.contains("eth0")),
        "the KVM's own port is never named in a rule"
    );
}

#[test]
fn teardown_undoes_every_setup_step() {
    let setup = setup_rules("eth1", "10.77.0.0/24");
    let teardown = teardown_rules("eth1", "10.77.0.0/24");
    let has = |rules: &[Vec<String>], flag: &str, chain: &str| {
        rules.iter().any(|r| r.iter().any(|a| a == flag) && r.iter().any(|a| a == chain))
    };

    for chain in ["RKVM_PT_IN", "RKVM_PT_FWD", "RKVM_PT_NAT"] {
        assert!(has(&setup, "-N", chain), "{chain} created");
        assert!(has(&teardown, "-F", chain), "{chain} flushed");
        assert!(has(&teardown, "-X", chain), "{chain} deleted");
    }
    let jumps = setup.iter().filter(|r| r.iter().any(|a| a == "-I")).count();
    let removed = teardown.iter().filter(|r| r.iter().any(|a| a == "-D")).count();
    assert_eq!(jumps, removed, "every inserted jump has a matching delete");
    let flush_at = |chain: &str| {
        teardown.iter().position(|r| r.iter().any(|a| a == "-F") && r.iter().any(|a| a == chain))
    };
    let delete_jump_at = |chain: &str| {
        teardown.iter().position(|r| r.iter().any(|a| a == "-D") && r.iter().any(|a| a == chain))
    };
    for chain in ["RKVM_PT_IN", "RKVM_PT_NAT"] {
        assert!(delete_jump_at(chain) < flush_at(chain), "{chain} unlinked before it is flushed");
    }
}

#[test]
fn config_is_off_by_default_and_not_written_out() {
    let cfg = Config::default();
    assert!(!cfg.internet_passthrough.enabled);
    let toml = toml::to_string_pretty(&cfg).expect("serialize");
    assert!(
        !toml.contains("internet_passthrough"),
        "untouched feature must not appear in the file"
    );

    let mut enabled = cfg;
    enabled.internet_passthrough.enabled = true;
    let toml = toml::to_string_pretty(&enabled).expect("serialize");
    assert!(toml.contains("internet_passthrough"));
    let back: Config = toml::from_str(&toml).expect("round trip");
    assert!(back.internet_passthrough.enabled);
    assert_eq!(back.internet_passthrough.interface, "eth1");
}

#[test]
fn config_validation_rules() {
    let ok = InternetPassthroughConfig::default();
    assert!(ok.validate().is_ok());
    assert_eq!(ok.gateway().expect("default address"), GATEWAY);

    let with = |f: fn(&mut InternetPassthroughConfig)| {
        let mut c = InternetPassthroughConfig::default();
        f(&mut c);
        c.validate().is_err()
    };
    assert!(with(|c| c.interface = "eth0".into()), "the management port is off limits");
    assert!(with(|c| c.interface = "lo".into()), "loopback is not a port to share");
    assert!(with(|c| c.interface = "tailscale0".into()), "tunnels are not ports to share");
    assert!(with(|c| c.interface = "wlan0".into()));
    assert!(!with(|c| c.interface = "eth2".into()));
    assert!(with(|c| c.interface = String::new()));
    assert!(with(|c| c.interface = "this-name-is-too-long".into()));
    assert!(with(|c| c.interface = "eth1; reboot".into()));
    assert!(with(|c| c.address = "8.8.8.8".into()), "public addresses are refused");
    assert!(with(|c| c.address = "not an ip".into()));
    assert!(with(|c| c.address = "10.77.0.150".into()), "inside the DHCP pool");
    assert!(with(|c| c.address = "10.77.0.0".into()));
    assert!(!with(|c| c.address = "192.168.77.254".into()));
}

#[test]
fn invalid_saved_settings_fall_back_to_off_instead_of_failing_load() {
    let mut cfg = Config::default();
    cfg.internet_passthrough.enabled = true;
    cfg.internet_passthrough.interface = "eth0".into();
    cfg.validate().expect("config still validates");
    assert_eq!(cfg.internet_passthrough, InternetPassthroughConfig::default());
}

const ROUTES: &str =
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

#[test]
fn the_port_carrying_the_uplink_is_refused_whatever_its_name() {
    let why = port_conflict("eth0", GATEWAY, ROUTES, &[]).expect("uplink refused");
    assert!(why.contains("uplink"), "{why}");
    let swapped = ROUTES.replace("eth0", "eth1");
    assert!(port_conflict("eth1", GATEWAY, &swapped, &[]).is_some());
    assert!(port_conflict("eth1", GATEWAY, ROUTES, &[]).is_none(), "the other port is free");
}

#[test]
fn a_port_with_a_lan_address_is_refused() {
    let lan = [Ipv4Addr::new(192, 168, 1, 50)];
    let why = port_conflict("eth1", GATEWAY, ROUTES, &lan).expect("LAN refused");
    assert!(why.contains("192.168.1.50"), "{why}");
}

#[test]
fn link_local_and_our_own_leftover_address_are_allowed() {
    let link_local = [Ipv4Addr::new(169, 254, 7, 7)];
    assert!(port_conflict("eth1", GATEWAY, ROUTES, &link_local).is_none());
    assert!(port_conflict("eth1", GATEWAY, ROUTES, &[GATEWAY]).is_none(), "left over from a crash");
    assert!(port_conflict("eth1", GATEWAY, ROUTES, &[]).is_none());
}
