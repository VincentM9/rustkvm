use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use tokio::process::Command;
use tracing::debug;

const CHAIN_IN: &str = "RKVM_PT_IN";
const CHAIN_FWD: &str = "RKVM_PT_FWD";
const CHAIN_NAT: &str = "RKVM_PT_NAT";
const MAX_DUPLICATE_JUMPS: usize = 16;

type Rule = Vec<String>;

fn rule(args: &[&str]) -> Rule {
    args.iter().map(|s| (*s).to_string()).collect()
}

/// Dedicated chains keep teardown exact: nothing else's rules are touched and
/// every change is a single jump at the top of a built-in chain.
pub fn setup_rules(iface: &str, subnet: &str) -> Vec<Rule> {
    vec![
        rule(&["-t", "filter", "-N", CHAIN_IN]),
        rule(&["-t", "filter", "-A", CHAIN_IN, "-p", "udp", "--dport", "67", "-j", "ACCEPT"]),
        rule(&["-t", "filter", "-A", CHAIN_IN, "-p", "icmp", "--icmp-type", "8", "-j", "ACCEPT"]),
        rule(&["-t", "filter", "-A", CHAIN_IN, "-j", "DROP"]),
        rule(&["-t", "filter", "-I", "INPUT", "1", "-i", iface, "-j", CHAIN_IN]),
        rule(&["-t", "filter", "-N", CHAIN_FWD]),
        rule(&["-t", "filter", "-A", CHAIN_FWD, "-i", iface, "!", "-o", iface, "-j", "ACCEPT"]),
        rule(&[
            "-t",
            "filter",
            "-A",
            CHAIN_FWD,
            "-o",
            iface,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ]),
        rule(&["-t", "filter", "-I", "FORWARD", "1", "-i", iface, "-j", CHAIN_FWD]),
        rule(&["-t", "filter", "-I", "FORWARD", "1", "-o", iface, "-j", CHAIN_FWD]),
        rule(&["-t", "nat", "-N", CHAIN_NAT]),
        rule(&["-t", "nat", "-A", CHAIN_NAT, "-j", "MASQUERADE"]),
        rule(&[
            "-t",
            "nat",
            "-I",
            "POSTROUTING",
            "1",
            "-s",
            subnet,
            "!",
            "-o",
            iface,
            "-j",
            CHAIN_NAT,
        ]),
    ]
}

/// Mirror of [`setup_rules`]; each step is allowed to fail so a partial
/// setup, or none at all, is cleaned up the same way.
pub fn teardown_rules(iface: &str, subnet: &str) -> Vec<Rule> {
    vec![
        rule(&["-t", "nat", "-D", "POSTROUTING", "-s", subnet, "!", "-o", iface, "-j", CHAIN_NAT]),
        rule(&["-t", "nat", "-F", CHAIN_NAT]),
        rule(&["-t", "nat", "-X", CHAIN_NAT]),
        rule(&["-t", "filter", "-D", "FORWARD", "-o", iface, "-j", CHAIN_FWD]),
        rule(&["-t", "filter", "-D", "FORWARD", "-i", iface, "-j", CHAIN_FWD]),
        rule(&["-t", "filter", "-F", CHAIN_FWD]),
        rule(&["-t", "filter", "-X", CHAIN_FWD]),
        rule(&["-t", "filter", "-D", "INPUT", "-i", iface, "-j", CHAIN_IN]),
        rule(&["-t", "filter", "-F", CHAIN_IN]),
        rule(&["-t", "filter", "-X", CHAIN_IN]),
    ]
}

pub fn subnet_of(gateway: Ipv4Addr, prefix: u8) -> String {
    let mask = super::netif::netmask(prefix);
    let net = Ipv4Addr::from(u32::from(gateway) & u32::from(mask));
    format!("{net}/{prefix}")
}

pub fn find_iptables() -> Option<PathBuf> {
    ["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables", "/bin/iptables"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

async fn run(bin: &PathBuf, args: &Rule) -> Result<()> {
    let out = Command::new(bin)
        .args(["-w", "5"])
        .args(args)
        .output()
        .await
        .with_context(|| format!("running {}", bin.display()))?;
    if !out.status.success() {
        bail!(
            "iptables {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Installs the rules, undoing any partial work if a step fails.
pub async fn apply(iface: &str, subnet: &str) -> Result<()> {
    let bin = find_iptables().context(
        "iptables is not installed in this firmware image (rebuild it with BR2_PACKAGE_IPTABLES=y)",
    )?;
    remove(iface, subnet).await;
    for step in setup_rules(iface, subnet) {
        if let Err(e) = run(&bin, &step).await {
            remove(iface, subnet).await;
            return Err(e.context(
                "the kernel is missing netfilter NAT support (CONFIG_NF_NAT, \
                 CONFIG_IP_NF_TARGET_MASQUERADE, CONFIG_NETFILTER_XT_MATCH_CONNTRACK)?",
            ));
        }
    }
    Ok(())
}

/// Removes the rules; never fails, since there may be nothing to remove.
pub async fn remove(iface: &str, subnet: &str) {
    let Some(bin) = find_iptables() else { return };
    for step in teardown_rules(iface, subnet) {
        // A crashed run can leave several identical jumps; delete them all.
        let attempts = if step.iter().any(|a| a == "-D") { MAX_DUPLICATE_JUMPS } else { 1 };
        for _ in 0..attempts {
            if let Err(e) = run(&bin, &step).await {
                debug!("passthrough teardown step skipped: {e}");
                break;
            }
        }
    }
}
