#!/usr/bin/env python3
"""Validate generated threat data and deterministic threat deployment bundle."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import pathlib
import re
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
GEN = ROOT / "generated"
DIST = ROOT / "dist"
BUNDLE = DIST / "tyfza1-threat-bundle.tar.gz"
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+$")


def parse_manifest(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def parse_nft_set_elements(nft_text: str, name: str) -> list[str]:
    match = re.search(rf"(?ms)^set {re.escape(name)} \{{\n(.*?)^\}}", nft_text)
    if not match:
        raise AssertionError(f"set {name} not found")
    body = match.group(1)
    elements = re.search(r"(?ms)elements = \{(.*?)^\t\}", body)
    if not elements:
        return []
    return [token.strip() for token in elements.group(1).split(",") if token.strip()]


def main() -> None:
    bad_text = (GEN / "16-bad-dst.nft").read_text()
    dpi_text = (GEN / "dpi-block-domains.txt").read_text()
    manifest = parse_manifest((GEN / "threat-manifest.txt").read_text())

    ips = parse_nft_set_elements(bad_text, "bad_dst_v4")
    assert len(ips) == int(manifest["bad_dst_count"]), "bad_dst count mismatch"
    assert 50 <= len(ips) <= 5000, f"bad_dst count out of bounds: {len(ips)}"
    assert len(ips) == len(set(ips)), "duplicate bad_dst entries"
    for raw in ips:
        ip = ipaddress.IPv4Address(raw)
        assert not (
            ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified
        ), f"non-public bad_dst entry: {ip}"
        assert ip not in ipaddress.ip_network("100.64.0.0/10"), f"CGNAT bad_dst entry: {ip}"
        assert ip not in ipaddress.ip_network("198.18.0.0/15"), f"benchmark bad_dst entry: {ip}"
    for resolver in ("1.1.1.1", "8.8.8.8", "223.5.5.5"):
        assert resolver not in ips, f"resolver unexpectedly in bad_dst: {resolver}"
    assert "chain bad_dst_enforce {" in bad_text
    assert "type filter hook forward priority filter - 10" in bad_text
    assert "meta mark & 0x00000100 == 0x00000100 return" in bad_text
    assert bad_text.count("@bad_dst_v4") == 2
    assert "counter drop" in bad_text

    dpi_domains = [
        line.strip()
        for line in dpi_text.splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert len(dpi_domains) == int(manifest["dpi_domains_count"]), "DPI domain count mismatch"
    assert 500 <= len(dpi_domains) <= 6000, f"DPI domain count out of bounds: {len(dpi_domains)}"
    assert len(dpi_domains) == len(set(dpi_domains)), "duplicate DPI domains"
    for domain in dpi_domains:
        assert 3 <= len(domain) <= 253, f"bad domain length: {domain}"
        assert DOMAIN_RE.match(domain), f"invalid DPI domain chars: {domain}"
        assert "." in domain and ".." not in domain, f"invalid DPI domain shape: {domain}"
        for label in domain.split("."):
            assert 1 <= len(label) <= 63 and not label.startswith("-") and not label.endswith("-"), (
                f"invalid DPI domain label: {domain}"
            )
        assert not domain.split(".")[-1].isdigit(), f"numeric TLD / IP in DPI domains: {domain}"

    assert manifest["bad_dst_nft_sha256"] == hashlib.sha256(bad_text.encode()).hexdigest()
    assert manifest["dpi_domains_sha256"] == hashlib.sha256(dpi_text.encode()).hexdigest()

    sha_text = (DIST / (BUNDLE.name + ".sha256")).read_text().strip()
    expected_sha, expected_name = sha_text.split(None, 1)
    assert expected_name == BUNDLE.name
    bundle_bytes = BUNDLE.read_bytes()
    assert hashlib.sha256(bundle_bytes).hexdigest() == expected_sha, "threat bundle sha256 mismatch"
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as archive:
        members = {member.name: archive.extractfile(member).read() for member in archive.getmembers()}
    assert set(members) == {
        "16-bad-dst.nft",
        "dpi-block-domains.txt",
        "manifest.txt",
    }, f"unexpected threat bundle members: {sorted(members)}"
    assert members["16-bad-dst.nft"] == bad_text.encode()
    assert members["dpi-block-domains.txt"] == dpi_text.encode()
    assert members["manifest.txt"] == (GEN / "threat-manifest.txt").read_text().encode()
    assert all(not member.startswith("/") and ".." not in member for member in members)

    print(
        "threat data OK: "
        f"bad_dst={len(ips)}, dpi_domains={len(dpi_domains)}, "
        f"bundle_sha256={expected_sha[:16]}..."
    )


if __name__ == "__main__":
    main()
