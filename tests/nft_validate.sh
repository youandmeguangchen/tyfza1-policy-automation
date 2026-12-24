#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp_file="$(mktemp)"
trap 'rm -f "$tmp_file"' EXIT

cat > "$tmp_file" <<EOF
table inet policy_test {
    include "$repo_root/generated/12-direct-generated.nft"
    include "$repo_root/generated/15-cn-ipv4.nft"
    include "$repo_root/generated/16-bad-dst.nft"
    chain policy_test_forward {
        type filter hook prerouting priority mangle - 5; policy accept;
        ip daddr @direct_opencode_v4 counter
        ip daddr @direct_tailscale_v4 counter
        ip daddr @cn_ipv4 counter
        ip daddr @bad_dst_v4 counter
    }
}
EOF

if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    nft_cmd=(sudo nft)
else
    nft_cmd=(nft)
fi
"${nft_cmd[@]}" -c -f "$tmp_file"
echo "nft syntax validation OK"
