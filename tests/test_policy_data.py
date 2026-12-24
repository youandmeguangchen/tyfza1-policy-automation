#!/usr/bin/env python3
"""Validate generated policy data and deterministic deployment bundle."""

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
BUNDLE = DIST / "tyfza1-policy-bundle.tar.gz"


def parse_manifest(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def extract_set_body(nft_text: str, name: str) -> str:
    match = re.search(rf"(?ms)^set {re.escape(name)} \{{\n(.*?)^\}}", nft_text)
    if not match:
        raise AssertionError(f"set {name} not found")
    return match.group(1)


def parse_set_networks(nft_text: str, name: str, version: int) -> set[ipaddress._BaseNetwork]:
    body = extract_set_body(nft_text, name)
    match = re.search(r"(?ms)elements = \{(.*?)\n\t\}", body)
    if not match:
        return set()
    values = [token.strip() for token in match.group(1).split(",") if token.strip()]
    networks: set[ipaddress._BaseNetwork] = set()
    for value in values:
        network = ipaddress.ip_network(value, strict=True)
        if network.version != version:
            raise AssertionError(f"{name}: wrong IP version {value}")
        networks.add(network)
    return networks


def is_public(network: ipaddress._BaseNetwork) -> bool:
    if network.is_private or network.is_loopback or network.is_link_local:
        return False
    if network.is_multicast or network.is_reserved or network.is_unspecified:
        return False
    if network.version == 4 and network.overlaps(ipaddress.ip_network("100.64.0.0/10")):
        return False
    return True


def assert_ip_in_networks(ip_text: str, networks: set[ipaddress._BaseNetwork]) -> bool:
    ip = ipaddress.ip_address(ip_text)
    return any(ip in network for network in networks)


def main() -> None:
    cn_text = (GEN / "15-cn-ipv4.nft").read_text()
    direct_text = (GEN / "12-direct-generated.nft").read_text()
    manifest = parse_manifest((GEN / "manifest.txt").read_text())

    cn_networks = parse_set_networks(cn_text, "cn_ipv4", 4)
    assert len(cn_networks) == int(manifest["cn_prefixes"]), "CN prefix count mismatch"
    assert len(cn_networks) >= 4000, "too few CN prefixes"
    for network in cn_networks:
        assert is_public(network), f"non-public CN network: {network}"
    assert assert_ip_in_networks("223.5.5.5", cn_networks), "CN probe missing 223.5.5.5"
    assert not assert_ip_in_networks("1.1.1.1", cn_networks), "1.1.1.1 unexpectedly CN"
    assert not assert_ip_in_networks("93.184.216.34", cn_networks), "example IP unexpectedly CN"

    opencode_v4 = parse_set_networks(direct_text, "direct_opencode_v4", 4)
    opencode_v6 = parse_set_networks(direct_text, "direct_opencode_v6", 6)
    tailscale_v4 = parse_set_networks(direct_text, "direct_tailscale_v4", 4)
    tailscale_v6 = parse_set_networks(direct_text, "direct_tailscale_v6", 6)
    assert opencode_v4, "no opencode IPv4 set"
    assert len(opencode_v4) == len(manifest["opencode_v4"].split()), "opencode v4 count mismatch"
    assert len(tailscale_v4) == int(manifest["tailscale_v4_count"]), "tailscale v4 count mismatch"
    assert len(tailscale_v6) == int(manifest["tailscale_v6_count"]), "tailscale v6 count mismatch"
    assert len(tailscale_v4) >= 50, "too few tailscale IPv4 endpoints"
    for name, networks in (
        ("opencode_v4", opencode_v4),
        ("opencode_v6", opencode_v6),
        ("tailscale_v4", tailscale_v4),
        ("tailscale_v6", tailscale_v6),
    ):
        for network in networks:
            assert is_public(network), f"non-public direct network in {name}: {network}"
        assert not assert_ip_in_networks("1.1.1.1", networks), f"1.1.1.1 in {name}"
    assert "chain direct_generated_guardrail" in direct_text
    assert "priority mangle - 9" in direct_text
    assert direct_text.count("0x00000100") >= 4
    assert manifest["cn_nft_sha256"] == hashlib.sha256(cn_text.encode()).hexdigest()
    assert manifest["direct_nft_sha256"] == hashlib.sha256(direct_text.encode()).hexdigest()

    sha_text = (DIST / (BUNDLE.name + ".sha256")).read_text().strip()
    expected_sha, expected_name = sha_text.split(None, 1)
    assert expected_name == BUNDLE.name
    bundle_bytes = BUNDLE.read_bytes()
    assert hashlib.sha256(bundle_bytes).hexdigest() == expected_sha, "bundle sha256 mismatch"
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:gz") as archive:
        members = {member.name: archive.extractfile(member).read() for member in archive.getmembers()}
    assert set(members) == {
        "12-direct-generated.nft",
        "15-cn-ipv4.nft",
        "manifest.txt",
    }, f"unexpected bundle members: {sorted(members)}"
    assert members["12-direct-generated.nft"] == direct_text.encode()
    assert members["15-cn-ipv4.nft"] == cn_text.encode()
    assert members["manifest.txt"] == (GEN / "manifest.txt").read_text().encode()
    assert all(not member.startswith("/") and ".." not in member for member in members)

    print(
        "policy data OK: "
        f"CN={len(cn_networks)} prefixes, opencode_v4={len(opencode_v4)}, "
        f"tailscale_v4={len(tailscale_v4)}, tailscale_v6={len(tailscale_v6)}, "
        f"bundle_sha256={expected_sha[:16]}..."
    )


if __name__ == "__main__":
    main()
