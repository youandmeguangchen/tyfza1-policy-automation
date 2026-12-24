# tyfza1-policy-automation

Public policy-data automation for an OpenWrt/fw4 router doing direct/CN classification before a downstream proxy gateway.

## What this repository provides

- **Mainland China IPv4 set** (`generated/15-cn-ipv4.nft`) generated from the official APNIC `delegated-apnic-latest` registry, filtered to `apnic|CN|ipv4` allocated/assigned records and collapsed to minimal CIDRs.
- **Direct guardrail IP sets** (`generated/12-direct-generated.nft`):
  - `direct_opencode_v4` / `direct_opencode_v6`: current `opencode.ai` A/AAAA records.
  - `direct_tailscale_v4` / `direct_tailscale_v6`: Tailscale control/login/log DNS plus all DERP node IPv4/IPv6 endpoints from `https://controlplane.tailscale.com/derpmap/default`.
  - A dedicated prerouting chain `direct_generated_guardrail` at `priority mangle - 9` sets reserved mark bit `0x100`, so later policy-routing chains skip these destinations.
- **Deterministic deployment bundle**:
  - `dist/tyfza1-policy-bundle.tar.gz`
  - `dist/tyfza1-policy-bundle.tar.gz.sha256`
  - Contains exactly `12-direct-generated.nft`, `15-cn-ipv4.nft`, and `manifest.txt`.
- **Scheduled GitHub Actions workflow** (`.github/workflows/policy-data.yml`):
  - runs every 6 hours and on `workflow_dispatch`;
  - fetches public sources, generates files, validates Python invariants and nftables syntax;
  - commits only when generated output actually changes.
- **Fail-safe generation**:
  - generator writes nothing to `generated/`/`dist/` until all fetches, sanity thresholds, public-IP checks, and set parsing succeed;
  - a failed fetch/DNS/validation stops the workflow and leaves the last known-good commit untouched.
- **Router-side safe sync script** (`router/tyfza1-policy-sync.sh`):
  - tries multiple public mirrors (raw GitHub, jsDelivr, github.com raw) for resilience;
  - verifies the bundle SHA-256 before touching router files;
  - snapshots previous files, runs `fw4 check`, reloads firewall, runs health checks, and automatically restores the previous files if validation/apply fails;
  - uses an exclusive lock, retries failed downloads, and keeps only recent backups.

## Sources and safety constraints

- APNIC source: <https://ftp.apnic.net/stats/apnic/delegated-apnic-latest>. The generated CN set rejects private/multicast/reserved networks and requires sanity probes.
- opencode.ai and Tailscale domains are resolved via DoH (Cloudflare/Google JSON API), with system-DNS fallback if configured.
- Tailscale DERP map nodes come directly from Tailscale's public DERP map; no Tailscale auth/API secrets are needed.
- No router credentials, private keys, VPS addresses, LAN topology, or firewall secrets are stored in this repository.
- Generated files are data-only; router-specific policy (VPS/private/CN rules, Tailscale UDP host exception, table management) stays on the router or in private backups.

## Router-side Tailscale direct notes

Marking control/DERP destination IPs handles Tailscale's HTTPS control plane and DERP relays. For direct peer-to-peer WireGuard UDP, the router also needs the router-side rule that marks the declared Tailscale client host's UDP traffic direct (or conventional UDP port rules `41641`/`3478`), because NAT can rewrite source ports and peers may advertise arbitrary public endpoint ports. Keep Tailscale client host entries in the router-local config, not in this public repository.

## Local testing

```sh
python3 scripts/generate.py --out generated --dist dist --dns-mode system
python3 tests/test_policy_data.py
# Requires nft installed:
bash tests/nft_validate.sh
```
