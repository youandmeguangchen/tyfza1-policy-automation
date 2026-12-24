# TYFZA1 Flow Control (`tyfza1-flow`)

Small OpenWrt/ImmortalWrt flow-control app: per-client IPv4 policy routing to a downstream proxy gateway, a LuCI web UI, DNS query tooling, and automatic DNS fallback when the downstream gateway (N3450) or its DNS path becomes unhealthy.

No compilation, no new packages, no kernel/DPI changes. It uses existing `fw4`/nftables, `uci`, BusyBox ash, `ucode`/rpcd, and LuCI JS.

## Files and install mapping

| Repository file | Router path |
| --- | --- |
| `tyfza1-flow` | `/usr/sbin/tyfza1-flow` (0755) |
| `tyfza1-flow.init` | `/etc/init.d/tyfza1-flow` (0755) |
| `tyfza1_flow.config` | `/etc/config/tyfza1_flow` (0600) — generic template; router-local addresses/rules are set locally |
| `luci/luci.tyfza1-flow` | `/usr/share/rpcd/ucode/luci.tyfza1-flow` (0755) |
| `luci/luci-app-tyfza1-flow.acl.json` | `/usr/share/rpcd/acl.d/luci-app-tyfza1-flow.json` |
| `luci/luci-app-tyfza1-flow.json` | `/usr/share/luci/menu.d/luci-app-tyfza1-flow.json` |
| `luci/tyfza1-flow-main.js` | `/www/luci-static/resources/view/tyfza1-flow/main.js` |

Install files, keep router-local UCI values under `/etc/config/tyfza1_flow`, then:

```sh
/usr/sbin/tyfza1-flow render          # dry-run: print generated nft rules
/usr/sbin/tyfza1-flow apply           # backup, validate fw4, reload, ensure ip rule/table
/etc/init.d/tyfza1-flow enable
/etc/init.d/tyfza1-flow start
/etc/init.d/rpcd restart
```

Existing policy-routing init scripts/chains should be disabled/retired during cutover so only `tyfza1_flow_prerouting` marks traffic. Existing `12-direct-generated.nft`, `15-cn-ipv4.nft`, `16-bad-dst.nft`, guardrail chains, and hardware-offload flowtable are left untouched and consumed as-is.

## Routing behavior

`fw4` chain `tyfza1_flow_prerouting` at `mangle - 4` marks eligible TCP/UDP packets with `mark` (default `0x666`) and sets conntrack mark bit `0x40000000`; the mark selects `table 888` (`ip rule 100`). `tyfza1-flow apply` also ensures the direct guardrail rule `pref 90 fwmark 0x100 lookup main` and the table default route via `next_hop dev lan_dev`.

A companion chain `tyfza1_flow_forward_guard` (forward hook, `filter - 5`) clears the DPI/offload gate bit (`0x80000000`) only for those proxied flows (`ct mark & 0x40000000`). This keeps hardware flowtable offload off proxied traffic, because offloading policy-routed flows bypasses table 888 / the downstream proxy path and breaks connections after the first few packets. Other flows keep the existing DPI offload gate and hardware offload behavior unchanged.

Always skipped (never marked):

- ingress not in `ingress_ifaces`;
- packets carrying the direct guardrail mark `0x100` (opencode/Tailscale/VPS/private direct guardrails);
- source in `skip_src` and destination in `skip_dst` (router-local: N3450/proxy subnets, VPS, private ranges as configured);
- destination in `@cn_ipv4` from the existing generated CN set.

Scope (`uci set tyfza1_flow.global.mode=...`):

- `pilot` (default): only enabled `config rule` sections; each rule is `src` IPv4/CIDR with optional `dst` IPv4/CIDR. This supports the minimal `.237` pilot and `.177 -> 1.1.1.1` canary without widening scope.
- `all_lan`: mark all otherwise-eligible TCP/UDP from the configured LAN ingress interfaces. Use only with explicit approval for broader LAN routing.

`apply` writes `/etc/nftables.d/40-tyfza1-flow.nft` atomically, snapshots the old file/config under `/root/tyfza1-flow-backups/`, runs `fw4 check`, reloads firewall, and restores the old nft file if validation/reload/route setup fails.

## N3450 health and DNS fallback

A procd-managed watcher (`tyfza1-flow watch`, every `health_interval` seconds) probes:

1. ICMP ping to `next_hop` (when `probe_ping=1`);
2. an A lookup of `dns_probe_domain` against the downstream DNS server (`dns_probe_server`).

After `health_failures` consecutive failures it switches `dnsmasq` to fallback DNS: sets `noresolv=0` and removes the `server` list, so dnsmasq uses `resolvfile` (ISP/resolv.auto). It **keeps** the nft marks, `ip rule`, and `table 888` route unchanged; domestic/direct traffic remains unaffected while marked proxy traffic may blackhole until the gateway recovers.

After `health_successes` consecutive successes it restores `noresolv=1` and the downstream `server` as a UCI **list** (`list server 'ip#53'` — dnsmasq init reads it with `config_list_foreach`), then restarts dnsmasq. State and transition logs are kept at `/var/run/tyfza1-flow.state` and `/var/log/tyfza1-flow.log`; state is inherited across reboots if UCI is left in fallback mode while the gateway is down.

Health probes only prove gateway reachability plus DNS responsiveness. If the gateway host stays up but its userspace proxy is broken while SmartDNS still answers from persistent cache, fallback can be delayed until the cache misses; a restricted node health endpoint is a possible phase-2 improvement.

## LuCI UI and rpcd API

Menu: **Network → TYFZA1 Flow Control** (`admin/network/tyfza1_flow`).

The page shows runtime status/DNS mode/counters, edits pilot rules and health thresholds, runs immediate probes, queries a domain through router dnsmasq and downstream DNS side by side, and tails logs. `save_config` rewrites `tyfza1_flow` UCI (validated IPs/CIDR/numbers) and invokes `apply`; on apply failure it restores the prior UCI config and reloads.

ubus object `luci.tyfza1-flow` methods: `status`, `save_config`, `apply`, `probe`, `dns_query`, `logs`.

## Rollback

1. Stop/disable `tyfza1-flow`: `/etc/init.d/tyfza1-flow disable; /etc/init.d/tyfza1-flow stop`.
2. Restore previous `/etc/nftables.d`, `/etc/config/dhcp`, `/etc/config/tyfza1_flow`, `/etc/init.d/tyfza1-policy-routing`, and old `30/31` policy nft files from the deployment backup.
3. Re-enable old policy service if desired and `/etc/init.d/firewall reload`; restart `dnsmasq` and `rpcd`.

## Local controller commands

```sh
tyfza1-flow render                 # print generated nft rules
tyfza1-flow apply                  # validate & activate
tyfza1-flow tick                   # one health probe/transition
tyfza1-flow runtime                # key=value status
tyfza1-flow query DOMAIN SERVER    # nslookup A query
```
