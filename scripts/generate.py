#!/usr/bin/env python3
"""Generate OpenWrt/nftables policy data for direct bypass + Mainland China IPv4.

All network data is generated deterministically from public sources:
  - APNIC delegated-apnic-latest (CN IPv4 allocated/assigned)
  - opencode.ai A/AAAA via DNS-over-HTTPS (with optional system-DNS fallback)
  - Tailscale DERP map + Tailscale control/login/log DNS

No router secrets, SSH keys, or private configuration are stored here.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

APNIC_URL = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"
DERPMAP_URL = "https://controlplane.tailscale.com/derpmap/default"
DOH_RESOLVERS = (
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
)
OPENCODE_DOMAINS = ("opencode.ai",)
TAILSCALE_DNS_DOMAINS = (
    "controlplane.tailscale.com",
    "log.tailscale.io",
    "login.tailscale.com",
)
REQUIRED_V4_DOMAINS = OPENCODE_DOMAINS + TAILSCALE_DNS_DOMAINS
MIN_CN_ENTRIES = 5000
MIN_CN_PREFIXES = 4000
MIN_DERP_REGIONS = 20
MIN_DERP_NODES = 50
BUNDLE_NAME = "tyfza1-policy-bundle.tar.gz"
USER_AGENT = "tyfza1-policy-automation/1.0"


def log(message: str) -> None:
    print(f"[policy-gen] {message}", file=sys.stderr, flush=True)


def fetch_url(url: str, timeout: int = 30, retries: int = 3) -> bytes:
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}")
                data = response.read()
                if not data:
                    raise RuntimeError("empty response")
                return data
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            log(f"fetch failed ({attempt}/{retries}) {url}: {exc}")
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"unable to fetch {url}: {last_error}")


def is_public_ip(ip: ipaddress._BaseAddress) -> bool:
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def validate_public_ips(addresses: set[str], label: str) -> set[str]:
    result: set[str] = set()
    for raw in addresses:
        ip = ipaddress.ip_address(raw)
        if not is_public_ip(ip):
            raise RuntimeError(f"non-public address for {label}: {raw}")
        result.add(str(ip))
    return result


def doh_query_once(base: str, name: str, rtype: str, timeout: int = 15) -> list[str]:
    url = base + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        payload = json.loads(response.read().decode("utf-8"))
    status = payload.get("Status", -1)
    if status != 0:
        raise RuntimeError(f"DNS status {status}")
    wanted = 1 if rtype == "A" else 28
    answers = payload.get("Answer") or []
    out: list[str] = []
    for answer in answers:
        if answer.get("type") == wanted and isinstance(answer.get("data"), str):
            out.append(answer["data"])
    return out


def resolve_doh(name: str, rtype: str) -> set[str]:
    errors: list[str] = []
    successful_resolvers = 0
    addresses: set[str] = set()
    for label, base in DOH_RESOLVERS:
        for attempt in range(1, 3):
            try:
                found = doh_query_once(base, name, rtype)
                successful_resolvers += 1
                addresses.update(found)
                break
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{label}({attempt}): {exc}")
                if attempt < 2:
                    time.sleep(1)
    if successful_resolvers == 0:
        raise RuntimeError(f"DoH failed for {name}/{rtype}: {'; '.join(errors)}")
    # Validate each answer now so a bad resolver cannot poison the set.
    return validate_public_ips(addresses, f"{name}/{rtype}")


def resolve_system(name: str, rtype: str) -> set[str]:
    family = socket.AF_INET if rtype == "A" else socket.AF_INET6
    infos = socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
    addresses = {info[4][0] for info in infos}
    return validate_public_ips(addresses, f"{name}/{rtype}")


def resolve_name(name: str, dns_mode: str) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {"A": set(), "AAAA": set()}
    for rtype in ("A", "AAAA"):
        errors: list[str] = []
        if dns_mode in ("auto", "doh"):
            try:
                result[rtype] = resolve_doh(name, rtype)
                if result[rtype]:
                    continue
            except Exception as exc:  # noqa: BLE001
                errors.append(f"doh: {exc}")
        if dns_mode in ("auto", "system"):
            try:
                result[rtype] = resolve_system(name, rtype)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"system: {exc}")
        if dns_mode == "doh" and not result[rtype] and errors:
            raise RuntimeError(f"resolve {name}/{rtype} failed: {'; '.join(errors)}")
        if dns_mode == "system" and not result[rtype] and errors:
            raise RuntimeError(f"resolve {name}/{rtype} failed: {'; '.join(errors)}")
    if name in REQUIRED_V4_DOMAINS and not result["A"]:
        raise RuntimeError(f"no A record for required domain {name}")
    return result


def parse_cn_ipv4(raw: bytes) -> tuple[list[ipaddress.IPv4Network], int, str]:
    text = raw.decode("ascii", errors="replace")
    networks_raw: list[ipaddress.IPv4Network] = []
    entries = 0
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        registry, cc, typ, start, value, _date, status = parts[:7]
        if registry != "apnic" or cc != "CN" or typ != "ipv4":
            continue
        if status not in ("allocated", "assigned"):
            continue
        first = int(ipaddress.IPv4Address(start))
        count = int(value)
        if count <= 0:
            raise RuntimeError(f"bad APNIC count: {line}")
        last = first + count - 1
        if last >= 2**32:
            raise RuntimeError(f"bad APNIC range: {line}")
        networks_raw.extend(
            ipaddress.summarize_address_range(
                ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
            )
        )
        entries += 1
    collapsed = list(ipaddress.collapse_addresses(networks_raw))
    if entries < MIN_CN_ENTRIES:
        raise RuntimeError(f"too few APNIC CN entries: {entries}")
    if len(collapsed) < MIN_CN_PREFIXES:
        raise RuntimeError(f"too few collapsed CN prefixes: {len(collapsed)}")
    for network in collapsed:
        if network.is_private or network.is_multicast or network.is_reserved:
            raise RuntimeError(f"non-public CN network: {network}")
    for probe in ("223.5.5.5", "153.3.238.28", "114.114.114.114"):
        ip = ipaddress.ip_address(probe)
        if not any(ip in network for network in collapsed):
            raise RuntimeError(f"CN sanity probe missing: {probe}")
    for probe in ("1.1.1.1", "93.184.216.34"):
        ip = ipaddress.ip_address(probe)
        if any(ip in network for network in collapsed):
            raise RuntimeError(f"unexpected CN membership: {probe}")
    digest = hashlib.sha256(raw).hexdigest()
    return collapsed, entries, digest


def format_elements(networks: list[str], per_line: int = 4, indent: str = "\t\t") -> list[str]:
    if not networks:
        return []
    lines: list[str] = []
    for index in range(0, len(networks), per_line):
        chunk = networks[index : index + per_line]
        suffix = "," if index + len(chunk) < len(networks) else ""
        lines.append(indent + ", ".join(chunk) + suffix)
    return lines


def render_set(name: str, ip_family: str, addresses: set[str], comment: str | None = None) -> str:
    networks = sorted(
        {ipaddress.ip_network(address) for address in addresses},
        key=lambda item: (int(item.network_address), item.prefixlen),
    )
    lines: list[str] = []
    if comment:
        for row in comment.splitlines():
            lines.append(f"## {row}")
    lines.append(f"set {name} {{")
    lines.append(f"\ttype {ip_family}_addr")
    lines.append("\tflags interval")
    lines.append("\tauto-merge")
    if networks:
        lines.append("\telements = {")
        lines.extend(format_elements([str(net) for net in networks]))
        lines.append("\t}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_direct_nft(opencode_v4: set[str], opencode_v6: set[str], tailscale_v4: set[str], tailscale_v6: set[str]) -> str:
    parts: list[str] = [
        "## Generated by https://github.com/youandmeguangchen/tyfza1-policy-automation - DO NOT EDIT",
        "## Direct guardrail additions: opencode.ai and Tailscale endpoint IPs.",
        "## Marked with reserved bit 0x100 so policy routing and table 888 never steer them.",
        "## Sources: DNS-over-HTTPS/system DNS for opencode.ai + Tailscale control/login/log;",
        "## Tailscale DERP map https://controlplane.tailscale.com/derpmap/default.",
        "",
    ]
    parts.append(
        render_set(
            "direct_opencode_v4",
            "ipv4",
            opencode_v4,
            comment=f"opencode.ai A records: {', '.join(sorted(opencode_v4)) or 'none'}",
        )
    )
    parts.append("")
    parts.append(render_set("direct_opencode_v6", "ipv6", opencode_v6))
    parts.append("")
    parts.append(
        render_set(
            "direct_tailscale_v4",
            "ipv4",
            tailscale_v4,
            comment="Tailscale control/login/log DNS + all DERP node IPv4 endpoints",
        )
    )
    parts.append("")
    parts.append(render_set("direct_tailscale_v6", "ipv6", tailscale_v6))
    parts.append("")
    parts.append(
        """chain direct_generated_guardrail {
\ttype filter hook prerouting priority mangle - 9; policy accept;

\t# Generated static endpoints: direct-only, never policy-routed.
\tip daddr @direct_opencode_v4 meta mark set meta mark | 0x00000100 counter comment "direct-generated:opencode-v4"
\tip6 daddr @direct_opencode_v6 meta mark set meta mark | 0x00000100 counter comment "direct-generated:opencode-v6"
\tip daddr @direct_tailscale_v4 meta mark set meta mark | 0x00000100 counter comment "direct-generated:tailscale-v4"
\tip6 daddr @direct_tailscale_v6 meta mark set meta mark | 0x00000100 counter comment "direct-generated:tailscale-v6"
}
"""
    )
    return "\n".join(parts)


def build_cn_nft(collapsed: list[ipaddress.IPv4Network], entries: int, apnic_sha: str) -> str:
    lines = [
        "## 中国大陆 IPv4 网段表（供策略路由 CN 直连判断）",
        "## 来源: APNIC delegated-apnic-latest (https://ftp.apnic.net/stats/apnic/delegated-apnic-latest)",
        f"## APNIC entries={entries}; collapsed_prefixes={len(collapsed)}",
        f"## APNIC raw sha256={apnic_sha}",
        "set cn_ipv4 {",
        "\ttype ipv4_addr",
        "\tflags interval",
        "\tauto-merge",
        "\telements = {",
    ]
    lines.extend(format_elements([str(net) for net in collapsed]))
    lines.extend(["\t}", "}"])
    return "\n".join(lines) + "\n"


def build_manifest(
    *,
    apnic_sha: str,
    entries: int,
    collapsed: list[ipaddress.IPv4Network],
    opencode_v4: set[str],
    opencode_v6: set[str],
    tailscale_v4: set[str],
    tailscale_v6: set[str],
    derp_regions: int,
    derp_nodes: int,
    cn_nft: bytes,
    direct_nft: bytes,
) -> str:
    row = {
        "schema": 1,
        "apnic_sha256": apnic_sha,
        "cn_entries": entries,
        "cn_prefixes": len(collapsed),
        "cn_nft_sha256": hashlib.sha256(cn_nft).hexdigest(),
        "direct_nft_sha256": hashlib.sha256(direct_nft).hexdigest(),
        "opencode_domains": " ".join(OPENCODE_DOMAINS),
        "opencode_v4": " ".join(sorted(opencode_v4)),
        "opencode_v6": " ".join(sorted(opencode_v6)),
        "tailscale_control_domains": " ".join(TAILSCALE_DNS_DOMAINS),
        "tailscale_derp_regions": derp_regions,
        "tailscale_derp_nodes": derp_nodes,
        "tailscale_v4_count": len(tailscale_v4),
        "tailscale_v6_count": len(tailscale_v6),
    }
    return "\n".join(f"{key}={row[key]}" for key in row) + "\n"


def write_if_changed(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() == data:
        return
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def build_bundle(dist_dir: pathlib.Path, files: list[tuple[str, bytes]]) -> None:
    dist_dir.mkdir(parents=True, exist_ok=True)
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as archive:
        for name, data in files:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    gzip_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gzip_buffer, mode="wb", mtime=0) as gz:
        gz.write(raw_tar.getvalue())
    tgz = gzip_buffer.getvalue()
    write_if_changed(dist_dir / BUNDLE_NAME, tgz)
    digest = hashlib.sha256(tgz).hexdigest()
    write_if_changed(
        dist_dir / (BUNDLE_NAME + ".sha256"),
        f"{digest}  {BUNDLE_NAME}\n".encode("ascii"),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="generated")
    parser.add_argument("--dist", default="dist")
    parser.add_argument("--dns-mode", choices=("auto", "doh", "system"), default="auto")
    args = parser.parse_args()

    out_dir = pathlib.Path(args.out)
    dist_dir = pathlib.Path(args.dist)

    log("fetching APNIC delegated stats")
    apnic_raw = fetch_url(APNIC_URL, timeout=45, retries=3)
    collapsed, entries, apnic_sha = parse_cn_ipv4(apnic_raw)
    log(f"CN entries={entries} collapsed_prefixes={len(collapsed)} apnic_sha={apnic_sha[:12]}...")

    log("resolving opencode.ai")
    opencode: dict[str, set[str]] = {"A": set(), "AAAA": set()}
    for domain in OPENCODE_DOMAINS:
        resolved = resolve_name(domain, args.dns_mode)
        opencode["A"].update(resolved["A"])
        opencode["AAAA"].update(resolved["AAAA"])
    if not opencode["A"]:
        raise RuntimeError("opencode.ai returned no IPv4 addresses")
    log(f"opencode v4={sorted(opencode['A'])} v6={sorted(opencode['AAAA'])}")

    log("fetching Tailscale DERP map")
    derp_raw = fetch_url(DERPMAP_URL, timeout=30, retries=3)
    derp = json.loads(derp_raw.decode("utf-8"))
    regions = derp.get("Regions") or {}
    derp_v4: set[str] = set()
    derp_v6: set[str] = set()
    derp_nodes = 0
    for region in regions.values():
        for node in region.get("Nodes", []):
            derp_nodes += 1
            for key, target in (("IPv4", derp_v4), ("IPv6", derp_v6)):
                value = node.get(key)
                if value:
                    target.add(str(ipaddress.ip_address(value)))
    if len(regions) < MIN_DERP_REGIONS or derp_nodes < MIN_DERP_NODES or not derp_v4:
        raise RuntimeError(
            f"unexpected DERP map: regions={len(regions)} nodes={derp_nodes} v4={len(derp_v4)}"
        )
    if len(regions) != len(derp.get("Regions") or {}):
        raise RuntimeError("DERP regions parsing mismatch")
    validate_public_ips(derp_v4, "DERP IPv4")
    validate_public_ips(derp_v6, "DERP IPv6")
    log(
        f"Tailscale DERP regions={len(regions)} nodes={derp_nodes} "
        f"v4={len(derp_v4)} v6={len(derp_v6)}"
    )

    tailscale_v4 = set(derp_v4)
    tailscale_v6 = set(derp_v6)
    for domain in TAILSCALE_DNS_DOMAINS:
        resolved = resolve_name(domain, args.dns_mode)
        tailscale_v4.update(resolved["A"])
        tailscale_v6.update(resolved["AAAA"])
    tailscale_v4 = validate_public_ips(tailscale_v4, "Tailscale IPv4")
    tailscale_v6 = validate_public_ips(tailscale_v6, "Tailscale IPv6")
    if not tailscale_v4:
        raise RuntimeError("Tailscale generated IPv4 set is empty")
    log(f"Tailscale total v4={len(tailscale_v4)} v6={len(tailscale_v6)}")

    direct_nft = build_direct_nft(
        opencode["A"], opencode["AAAA"], tailscale_v4, tailscale_v6
    )
    cn_nft = build_cn_nft(collapsed, entries, apnic_sha)
    manifest = build_manifest(
        apnic_sha=apnic_sha,
        entries=entries,
        collapsed=collapsed,
        opencode_v4=opencode["A"],
        opencode_v6=opencode["AAAA"],
        tailscale_v4=tailscale_v4,
        tailscale_v6=tailscale_v6,
        derp_regions=len(regions),
        derp_nodes=derp_nodes,
        cn_nft=cn_nft.encode("utf-8"),
        direct_nft=direct_nft.encode("utf-8"),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    write_if_changed(out_dir / "12-direct-generated.nft", direct_nft.encode("utf-8"))
    write_if_changed(out_dir / "15-cn-ipv4.nft", cn_nft.encode("utf-8"))
    write_if_changed(out_dir / "manifest.txt", manifest.encode("utf-8"))
    build_bundle(
        dist_dir,
        [
            ("12-direct-generated.nft", direct_nft.encode("utf-8")),
            ("15-cn-ipv4.nft", cn_nft.encode("utf-8")),
            ("manifest.txt", manifest.encode("utf-8")),
        ],
    )
    log(f"wrote {out_dir} and {dist_dir}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"ERROR: {exc}")
        raise SystemExit(1)
