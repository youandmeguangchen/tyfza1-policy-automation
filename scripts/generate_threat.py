#!/usr/bin/env python3
"""Generate conservative threat data for TYFZA1 (bad-destination IPv4 + DPI domains).

Data is generated deterministically from public threat feeds:
  - abuse.ch Feodo Tracker recommended IP blocklist (optional if unavailable)
  - drb-ra/C2IntelFeeds IPC2s
  - AnAverageBeing/openshield-blocklists c2 IPv4 (+ CIDR file parsed conservatively)
  - malware-filter URLhaus domains (primary GitLab Pages, fallback pages.dev)

Only exact public IPv4 host entries and strict hostname domains are emitted.
CIDRs, private/reserved/CGNAT addresses, generic resolver/NTP allowlist IPs,
and non-hostname tokens are rejected. No local router/VPS/LAN addresses,
credentials, or private configuration are stored in this repository.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import ipaddress
import os
import pathlib
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request

USER_AGENT = "tyfza1-policy-automation-threat/1.0"
BUNDLE_NAME = "tyfza1-threat-bundle.tar.gz"

BAD_IP_FEEDS = (
    ("feodo_recommended", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"),
    ("c2intel_ipc2s", "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s.csv"),
    ("openshield_c2_ipv4", "https://raw.githubusercontent.com/AnAverageBeing/openshield-blocklists/main/feeds/c2/ipv4.txt"),
    ("openshield_c2_cidrs", "https://raw.githubusercontent.com/AnAverageBeing/openshield-blocklists/main/feeds/c2/ipv4-cidrs.txt"),
)
DPI_DOMAIN_URLS = (
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
    "https://urlhaus-filter.pages.dev/urlhaus-filter-domains.txt",
)

# Public-safe generic allowlist. Router-local allowlist (VPS/direct/private/etc.)
# is intentionally not hardcoded here; it is applied by router-local nft/config.
PUBLIC_IP_ALLOWLIST = {
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
    "223.5.5.5", "223.6.6.6", "119.29.29.29", "114.114.114.114", "180.76.76.76",
    "162.159.200.1", "162.159.200.123",
}

MIN_BAD_DST = 50
MAX_BAD_DST = 5000
MIN_DPI_DOMAINS = 500
MAX_DPI_DOMAINS = 6000
MIN_NONEMPTY_IP_FEEDS = 2
MIN_DPI_DOMAIN_LENGTH = 3
MAX_DPI_DOMAIN_LENGTH = 253

DOMAIN_RE = re.compile(r"^[a-z0-9.-]+$")


def log(message: str) -> None:
    print(f"[threat-gen] {message}", file=sys.stderr, flush=True)


def fetch_url(url: str, timeout: int = 20, retries: int = 2) -> bytes:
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
                time.sleep(1)
    raise RuntimeError(f"unable to fetch {url}: {last_error}")


def is_global_ipv4(ip: ipaddress.IPv4Address) -> bool:
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    if ip in ipaddress.ip_network("192.0.0.0/24"):
        return False
    if ip in ipaddress.ip_network("198.18.0.0/15"):
        return False
    return True


def parse_bad_ip_feed(raw: bytes) -> tuple[set[str], dict[str, int]]:
    text = raw.decode("utf-8", errors="replace")
    valid: set[str] = set()
    stats = {"lines": 0, "tokens": 0, "valid": 0, "invalid": 0, "filtered": 0, "duplicates": 0}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        stats["lines"] += 1
        token = re.split(r"[,;\s]+", line)[0].strip()
        if not token:
            continue
        stats["tokens"] += 1
        if "/" in token:
            # Feed CIDRs are not emitted: this build is exact-host-only.
            stats["filtered"] += 1
            continue
        try:
            ip = ipaddress.IPv4Address(token)
        except ipaddress.AddressValueError:
            stats["invalid"] += 1
            continue
        if not is_global_ipv4(ip):
            stats["filtered"] += 1
            continue
        ip_text = str(ip)
        if ip_text in PUBLIC_IP_ALLOWLIST:
            stats["filtered"] += 1
            continue
        if ip_text in valid:
            stats["duplicates"] += 1
            continue
        valid.add(ip_text)
        stats["valid"] += 1
    return valid, stats


def normalize_domain(raw: str) -> str | None:
    s = raw.strip().lower()
    if s.endswith("."):
        s = s.rstrip(".")
    if not (MIN_DPI_DOMAIN_LENGTH <= len(s) <= MAX_DPI_DOMAIN_LENGTH):
        return None
    if ".." in s or "." not in s or not DOMAIN_RE.match(s):
        return None
    labels = s.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not (1 <= len(label) <= 63) or label.startswith("-") or label.endswith("-"):
            return None
    if labels[-1].isdigit():
        return None
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass
    return s


def parse_dpi_domains(raw: bytes) -> tuple[list[str], dict[str, int]]:
    text = raw.decode("utf-8", errors="replace")
    domains: set[str] = set()
    stats = {"lines": 0, "valid": 0, "invalid": 0, "duplicates": 0}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", ";")):
            continue
        stats["lines"] += 1
        token = re.split(r"\s+", line, maxsplit=1)[0]
        normalized = normalize_domain(token)
        if normalized is None:
            stats["invalid"] += 1
            continue
        if normalized in domains:
            stats["duplicates"] += 1
            continue
        domains.add(normalized)
        stats["valid"] += 1
    return sorted(domains), stats


def format_elements(items: list[str], per_line: int = 4, indent: str = "\t\t") -> list[str]:
    lines: list[str] = []
    for index in range(0, len(items), per_line):
        chunk = items[index : index + per_line]
        suffix = "," if index + len(chunk) < len(items) else ""
        lines.append(indent + ", ".join(chunk) + suffix)
    return lines


def build_bad_dst_nft(ips: list[str]) -> str:
    lines = [
        "## Generated by https://github.com/youandmeguangchen/tyfza1-policy-automation - DO NOT EDIT",
        "## Threat data: high-confidence malicious/C2 destination IPv4 hosts (exact only).",
        "## Exempt traffic carries the direct guardrail mark bit 0x100 (VPS/opencode/Tailscale/",
        "## private/CGNAT/local allowlist). Router-local 14-bad-dst-allowlist.nft marks extra",
        "## public resolver/NTP/VPS exceptions with the same reserved bit before this hook.",
        "",
        "set bad_dst_v4 {",
        "\ttype ipv4_addr",
        "\tflags interval",
        "\tauto-merge",
        "\telements = {",
    ]
    lines.extend(format_elements(sorted(ips, key=lambda value: int(ipaddress.IPv4Address(value)))))
    lines.extend([
        "\t}",
        "}",
        "",
        "chain bad_dst_enforce {",
        "\ttype filter hook forward priority filter - 10; policy accept;",
        "",
        "\t# Direct/exempt destinations are never dropped by threat feeds.",
        "\tmeta mark & 0x00000100 == 0x00000100 return",
        "",
        "\tip daddr @bad_dst_v4 counter drop comment \"threat:bad-dst-drop\"",
        "\tip saddr @bad_dst_v4 counter drop comment \"threat:bad-src-drop\"",
        "}",
        "",
    ])
    return "\n".join(lines)


def build_dpi_domains_file(domains: list[str], source_sha: str) -> str:
    lines = [
        "## Generated by https://github.com/youandmeguangchen/tyfza1-policy-automation - DO NOT EDIT",
        "## DPI blocked domains from URLhaus malware-filter public domain feed.",
        f"## source_sha256={source_sha}; count={len(domains)}",
    ]
    lines.extend(domains)
    return "\n".join(lines) + "\n"


def build_manifest(
    *,
    bad_count: int,
    dpi_count: int,
    dpi_source_sha: str,
    bad_nft: bytes,
    dpi_file: bytes,
) -> str:
    rows = [
        ("schema", 1),
        ("bad_dst_count", bad_count),
        ("bad_dst_ip_feeds", " ".join(name for name, _ in BAD_IP_FEEDS)),
        ("bad_dst_nft_sha256", hashlib.sha256(bad_nft).hexdigest()),
        ("dpi_domains_count", dpi_count),
        ("dpi_domain_source_sha256", dpi_source_sha),
        ("dpi_domains_sha256", hashlib.sha256(dpi_file).hexdigest()),
    ]
    return "\n".join(f"{key}={value}" for key, value in rows) + "\n"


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
    args = parser.parse_args()
    out_dir = pathlib.Path(args.out)
    dist_dir = pathlib.Path(args.dist)

    bad_ips: set[str] = set()
    nonempty_ip_feeds = 0
    for name, url in BAD_IP_FEEDS:
        try:
            raw = fetch_url(url)
        except Exception as exc:  # noqa: BLE001
            log(f"WARNING: optional bad-IP feed {name} unavailable: {exc}")
            continue
        parsed, stats = parse_bad_ip_feed(raw)
        log(f"bad-IP feed {name}: raw={len(raw)} stats={stats} parsed={len(parsed)}")
        if parsed:
            nonempty_ip_feeds += 1
            bad_ips.update(parsed)
    if nonempty_ip_feeds < MIN_NONEMPTY_IP_FEEDS:
        raise RuntimeError(
            f"too few non-empty bad-IP feeds: {nonempty_ip_feeds} < {MIN_NONEMPTY_IP_FEEDS}"
        )
    if not (MIN_BAD_DST <= len(bad_ips) <= MAX_BAD_DST):
        raise RuntimeError(f"bad_dst count out of bounds: {len(bad_ips)} (allowed {MIN_BAD_DST}..{MAX_BAD_DST})")

    dpi_raw: bytes | None = None
    dpi_source_url = ""
    last_error: Exception | None = None
    for url in DPI_DOMAIN_URLS:
        try:
            dpi_raw = fetch_url(url, timeout=30, retries=2)
            dpi_source_url = url
            break
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            log(f"DPI domain source failed: {url}: {exc}")
    if dpi_raw is None:
        raise RuntimeError(f"unable to fetch DPI domain feed: {last_error}")
    dpi_domains, dpi_stats = parse_dpi_domains(dpi_raw)
    log(f"DPI domain feed {dpi_source_url}: raw={len(dpi_raw)} stats={dpi_stats} unique={len(dpi_domains)}")
    if not (MIN_DPI_DOMAINS <= len(dpi_domains) <= MAX_DPI_DOMAINS):
        raise RuntimeError(
            f"dpi domain count out of bounds: {len(dpi_domains)} (allowed {MIN_DPI_DOMAINS}..{MAX_DPI_DOMAINS})"
        )

    bad_nft = build_bad_dst_nft(sorted(bad_ips, key=lambda value: int(ipaddress.IPv4Address(value))))
    dpi_source_sha = hashlib.sha256(dpi_raw).hexdigest()
    dpi_file_text = build_dpi_domains_file(dpi_domains, dpi_source_sha)
    manifest = build_manifest(
        bad_count=len(bad_ips),
        dpi_count=len(dpi_domains),
        dpi_source_sha=dpi_source_sha,
        bad_nft=bad_nft.encode("utf-8"),
        dpi_file=dpi_file_text.encode("utf-8"),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    write_if_changed(out_dir / "16-bad-dst.nft", bad_nft.encode("utf-8"))
    write_if_changed(out_dir / "dpi-block-domains.txt", dpi_file_text.encode("utf-8"))
    write_if_changed(out_dir / "threat-manifest.txt", manifest.encode("utf-8"))
    build_bundle(
        dist_dir,
        [
            ("16-bad-dst.nft", bad_nft.encode("utf-8")),
            ("dpi-block-domains.txt", dpi_file_text.encode("utf-8")),
            ("manifest.txt", manifest.encode("utf-8")),
        ],
    )
    log(f"wrote {out_dir} and {dist_dir} (bad_dst={len(bad_ips)}, dpi_domains={len(dpi_domains)})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        log(f"ERROR: {exc}")
        raise SystemExit(1)
