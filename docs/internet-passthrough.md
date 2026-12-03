# Internet passthrough

Gives the target machine internet access through the KVM: plug the target into a spare
Ethernet port on the KVM board and it gets an address, DNS and a route out through the KVM's
own connection. Off by default; nothing changes until you enable it.

```text
router ── eth0 ── KVM ── eth1 ── target machine
                   │
                   └ NAT + DHCP on 10.77.0.0/24 (eth1 only)
```

The KVM's own port (`eth0`) is never reconfigured, so enabling or disabling this cannot cut
the KVM off the network.

## Check the device first

Before building firmware, run this on the device (it uses `/proc`, not `ip`):

```bash
cat /proc/net/route; ls /sys/class/net
zcat /proc/config.gz | grep -E '^CONFIG_(IP_NF_IPTABLES|IP_NF_FILTER|IP_NF_NAT|IP_NF_TARGET_MASQUERADE|NETFILTER_XT_MATCH_CONNTRACK|NF_TABLES)='
```

- `/proc/net/route` shows which port carries your LAN connection (the one with the
  `00000000` default route). The target goes on the **other** one; the interface name is
  what you pass as `interface`.
- If the kernel has `NF_TABLES` but none of the `IP_NF_*` options, the iptables this build
  installs cannot do NAT and the kernel config needs changing first.

## Requirements

- A board with a second Ethernet port (the default is `eth1`).
- A firmware with `iptables` (`BR2_PACKAGE_IPTABLES=y`, added by
  `os/rk3588/patches/buildroot/0003-rustkvm-defconfig-iptables.patch`; a reflash) and a
  kernel with netfilter NAT (`nf_nat`, `iptable_nat`, `xt_MASQUERADE`, `xt_conntrack`).
  If a piece is missing, enabling fails with an error naming it and nothing is changed.
- The target set to DHCP on that port.

## Use

There is no Settings toggle yet; the feature is driven by RPC. In `noPassword` mode leave
the header out; otherwise use an API token, see [api.md](api.md#api-tokens).

```bash
# enable (pass "address" if 10.77.0.0/24 clashes with a network you use)
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"setInternetPassthrough","params":{"enabled":true,"interface":"eth1"}}'

# status: running, cable, leases handed out, last error
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":2,"method":"getInternetPassthrough"}'

# disable
curl -k https://rustkvm.local/device/rpc \
  -H "Authorization: Bearer $RUSTKVM_TOKEN" \
  -d '{"jsonrpc":"2.0","id":3,"method":"setInternetPassthrough","params":{"enabled":false}}'
```

`setInternetPassthrough` also takes `address` (default `10.77.0.1`; any private address whose
last octet is not in 100-199, the DHCP pool). The setting is saved only after it has taken
effect, and is re-applied on boot.

## What it does

| Piece | Behaviour |
| --- | --- |
| Address | The port gets `address/24` (ioctl, no `ip` needed). dhcpcd is told to let go of the port; a supervisor puts the address back if something removes it. |
| DHCP | Built-in server on that port only: lease 1 h from `.100`-`.199`, router = the KVM, DNS = the KVM's own upstream resolvers (public resolvers if it has none). |
| Forwarding | `ip_forward` is turned on and restored to its previous value on disable. |
| Firewall | Own chains `RKVM_PT_IN`, `RKVM_PT_FWD`, `RKVM_PT_NAT` with one jump each, removed on disable and on shutdown. The target can reach the internet and your LAN through NAT, but **cannot reach the KVM itself** (its web UI, SSH) except DHCP and ping. |
| Safety | Refuses a port that carries the default route (the uplink, whatever its name), a port that already has an address from another network (it is on a LAN with its own DHCP server), non-Ethernet names (`lo`, `tailscale0`, `wlan0`), `eth0`, a subnet that overlaps another interface, public addresses and failsafe mode. A bad saved value falls back to off at boot. |

## Cautions

- **Do not plug this port into your LAN.** It runs a DHCP server; on a shared network it
  would hand out addresses to other machines. Enabling is refused if the port already has a
  LAN address, but a cable moved after enabling is not caught: the port is for the target only.
- **Other things now see `10.77.0.1`.** mDNS (`rustkvm.local`) and WebRTC may advertise it
  too; from your LAN `rustkvm.local` must still resolve to the `eth0` address.
- **Wake-on-LAN** broadcasts go out on `eth0`, so a target moved onto this port may not be
  woken by it. ATX power control is unaffected.
- The section is written to `config.toml` only once you change it. Disable it before
  flashing firmware that predates this feature if you changed the interface or address,
  otherwise that firmware refuses the unknown key.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `setInternetPassthrough` fails with "interface 'eth1' does not exist" | The board has one port, or it is named differently: `ls /sys/class/net`. |
| "iptables is not installed" | Firmware without the defconfig change; reflash a build that has it. |
| "kernel is missing netfilter NAT support" | `zcat /proc/config.gz \| grep -E 'NF_NAT\|MASQUERADE\|XT_MATCH_CONNTRACK'` |
| Target gets no address | `getInternetPassthrough`: `cable_connected`, `leases`; target set to DHCP. |
| Address but no internet | `cat /proc/sys/net/ipv4/ip_forward` is 1, `iptables -t nat -S POSTROUTING` has the `RKVM_PT_NAT` jump, and the KVM itself has internet. |
