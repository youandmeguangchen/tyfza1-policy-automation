#!/bin/sh
# TYFZA1 policy-data sync: fetch signed policy bundle from GitHub raw,
# verify SHA-256, stage, validate with fw4 check, reload, health-check,
# and automatically roll back on any failure.
#
# Config (optional): /etc/tyfza1-policy-sync.conf
#   REPO_BASE_URLS='https://raw.githubusercontent.com/youandmeguangchen/tyfza1-policy-automation/main/dist https://cdn.jsdelivr.net/gh/youandmeguangchen/tyfza1-policy-automation@main/dist'
#
# Multiple mirrors are tried in order; each downloaded bundle is verified by SHA-256.
#
# This script is intentionally dependency-light for OpenWrt/BusyBox ash.

set -u

CONF="${TYFZA1_POLICY_SYNC_CONF:-/etc/tyfza1-policy-sync.conf}"
if [ -r "$CONF" ]; then
    # shellcheck disable=SC1090
    . "$CONF"
fi

: "${REPO_BASE_URLS:=https://raw.githubusercontent.com/youandmeguangchen/tyfza1-policy-automation/main/dist https://cdn.jsdelivr.net/gh/youandmeguangchen/tyfza1-policy-automation@main/dist https://github.com/youandmeguangchen/tyfza1-policy-automation/raw/main/dist}"
: "${NFT_DIR:=/etc/nftables.d}"
: "${BACKUP_ROOT:=/root/tyfza1-policy-sync-backups}"
: "${STATE_FILE:=/root/tyfza1-policy-sync.last-success}"
: "${LOG_FILE:=/var/log/tyfza1-policy-sync.log}"
: "${LOCK_FILE:=/var/lock/tyfza1-policy-sync.lock}"
: "${KEEP_BACKUPS:=10}"
: "${HTTP_CONNECT_TIMEOUT:=6}"
: "${HTTP_MAX_TIME:=20}"

BUNDLE_NAME="tyfza1-policy-bundle.tar.gz"
TARGET_FILES="12-direct-generated.nft 15-cn-ipv4.nft"
WORK=""

log() {
    msg="$(date -Is 2>/dev/null || date) $*"
    printf '%s\n' "$msg" >> "$LOG_FILE" 2>/dev/null || true
    logger -t tyfza1-policy-sync "$*" 2>/dev/null || true
}

die() {
    log "ERROR: $*"
    printf '%s\n' "tyfza1-policy-sync: $*" >&2
    exit 1
}

cleanup() {
    [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
if ! flock -n 9; then
    log "another sync is already running; exiting"
    exit 0
fi

for cmd in curl tar sha256sum awk grep sed nft fw4 flock; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing required command: $cmd"
done

WORK="$(mktemp -d /tmp/tyfza1-policy-sync.XXXXXX)" || die "mktemp failed"
chmod 700 "$WORK"
BUNDLE="$WORK/$BUNDLE_NAME"
BUNDLE_SHA="$WORK/$BUNDLE_NAME.sha256"
STAGE="$WORK/stage"
mkdir -p "$STAGE"

download_pair() {
    base="$1"
    rm -f "$BUNDLE" "$BUNDLE_SHA"
    curl -fSsL --retry 1 --retry-delay 1 --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
        -o "$BUNDLE_SHA" "$base/$BUNDLE_NAME.sha256" || return 1
    curl -fSsL --retry 1 --retry-delay 1 --connect-timeout "$HTTP_CONNECT_TIMEOUT" --max-time "$HTTP_MAX_TIME" \
        -o "$BUNDLE" "$base/$BUNDLE_NAME" || return 1
    expected="$(awk 'NR==1 {print $1}' "$BUNDLE_SHA")"
    printf '%s\n' "$expected" | grep -Eq '^[0-9a-fA-F]{64}$' || {
        log "invalid SHA-256 sidecar content from $base"
        return 1
    }
    actual="$(sha256sum "$BUNDLE" | awk '{print $1}')"
    if [ "$actual" != "$expected" ]; then
        log "bundle SHA-256 mismatch from $base (expected $expected actual $actual)"
        return 1
    fi
    log "bundle verified from $base sha256=$actual"
    return 0
}

try_download_bases() {
    for base in $REPO_BASE_URLS; do
        if download_pair "$base"; then
            return 0
        fi
        log "mirror failed: $base"
    done
    return 1
}

downloaded=0
for attempt in 1 2 3; do
    if try_download_bases; then
        downloaded=1
        break
    fi
    log "download/verify attempt $attempt failed across all mirrors"
    [ "$attempt" -lt 3 ] && sleep 5
done
[ "$downloaded" -eq 1 ] || die "download/checksum failed across all mirrors; keeping existing policy files"

list_ok=1
entries="$(tar -tzf "$BUNDLE" 2>/dev/null | LC_ALL=C sort)" || list_ok=0
expected_entries="$(printf '%s\n' 12-direct-generated.nft 15-cn-ipv4.nft manifest.txt | LC_ALL=C sort)"
if [ "$list_ok" -ne 1 ] || [ "$entries" != "$expected_entries" ]; then
    die "unexpected bundle contents; refusing to extract"
fi

tar -xzf "$BUNDLE" -C "$STAGE" || die "bundle extraction failed"
for f in 12-direct-generated.nft 15-cn-ipv4.nft manifest.txt; do
    [ -s "$STAGE/$f" ] || die "missing/empty bundle file: $f"
done

check_manifest_hash() {
    key="$1"
    file="$2"
    expected="$(sed -n "s/^${key}=//p" "$STAGE/manifest.txt" | head -n 1)"
    actual="$(sha256sum "$STAGE/$file" | awk '{print $1}')"
    [ -n "$expected" ] && [ "$expected" = "$actual" ]
}
check_manifest_hash direct_nft_sha256 12-direct-generated.nft || die "manifest direct_nft_sha256 mismatch"
check_manifest_hash cn_nft_sha256 15-cn-ipv4.nft || die "manifest cn_nft_sha256 mismatch"

grep -q '^set cn_ipv4 {' "$STAGE/15-cn-ipv4.nft" || die "generated CN set header missing"
grep -q '^set direct_opencode_v4 {' "$STAGE/12-direct-generated.nft" || die "generated opencode set header missing"
grep -q '^set direct_tailscale_v4 {' "$STAGE/12-direct-generated.nft" || die "generated tailscale set header missing"
grep -q '^chain direct_generated_guardrail {' "$STAGE/12-direct-generated.nft" || die "generated chain header missing"

changed=0
for f in $TARGET_FILES; do
    if [ -f "$NFT_DIR/$f" ]; then
        old_hash="$(sha256sum "$NFT_DIR/$f" | awk '{print $1}')"
        new_hash="$(sha256sum "$STAGE/$f" | awk '{print $1}')"
        [ "$old_hash" = "$new_hash" ] || changed=1
    else
        changed=1
    fi
done
if [ "$changed" -eq 0 ]; then
    log "already up to date; no changes"
    exit 0
fi

if ! fw4 check > "$WORK/fw4-before.log" 2>&1; then
    cat "$WORK/fw4-before.log" >&2
    die "current fw4 check failed before change; aborting without changes"
fi

had_default=0
ip route show default 2>/dev/null | grep -q . && had_default=1
gw="$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="via") {print $(i+1); exit}}')"

backup_dir="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$backup_dir" || die "cannot create backup dir $backup_dir"
chmod 700 "$BACKUP_ROOT" "$backup_dir" 2>/dev/null || true
for f in $TARGET_FILES; do
    if [ -f "$NFT_DIR/$f" ]; then
        cp "$NFT_DIR/$f" "$backup_dir/$f" || die "backup copy failed for $f"
        chmod 600 "$backup_dir/$f" 2>/dev/null || true
    else
        : > "$backup_dir/$f.absent"
        chmod 600 "$backup_dir/$f.absent" 2>/dev/null || true
    fi
done
cp "$STAGE/manifest.txt" "$backup_dir/new-manifest.txt" || die "backup manifest copy failed"
chmod 600 "$backup_dir/new-manifest.txt" 2>/dev/null || true

rollback() {
    reason="$1"
    log "ERROR: apply failed ($reason); rolling back previous policy files from $backup_dir"
    for f in $TARGET_FILES; do
        rm -f "$NFT_DIR/.$f.new" "$NFT_DIR/.$f.rollback"
        if [ -f "$backup_dir/$f" ]; then
            if cp "$backup_dir/$f" "$NFT_DIR/.$f.rollback" && chmod 644 "$NFT_DIR/.$f.rollback" \
                && mv "$NFT_DIR/.$f.rollback" "$NFT_DIR/$f"; then
                log "restored $f from backup"
            else
                log "CRITICAL: failed to restore $f"
            fi
        else
            rm -f "$NFT_DIR/$f"
            log "removed newly created $f (did not exist before)"
        fi
    done
    if /etc/init.d/firewall reload > "$WORK/rollback-reload.log" 2>&1; then
        log "rollback firewall reload rc=0"
    else
        log "WARNING: rollback firewall reload failed; see /init.d/firewall logs"
    fi
    sleep 1
    if fw4 check > "$WORK/rollback-check.log" 2>&1; then
        log "rollback fw4 check OK"
    else
        cat "$WORK/rollback-check.log" >&2
        log "CRITICAL: rollback fw4 check failed"
    fi
    cat "$WORK/fw4-check.log" 2>/dev/null >&2 || true
    cat "$WORK/fw4-reload.log" 2>/dev/null >&2 || true
    die "rolled back: $reason"
}

for f in $TARGET_FILES; do
    cp "$STAGE/$f" "$NFT_DIR/.$f.new" || rollback "copy $f failed"
    chmod 644 "$NFT_DIR/.$f.new" || rollback "chmod $f failed"
    mv "$NFT_DIR/.$f.new" "$NFT_DIR/$f" || rollback "install $f failed"
done

if ! fw4 check > "$WORK/fw4-check.log" 2>&1; then
    rollback "fw4 check failed after installing staged files"
fi

if ! /etc/init.d/firewall reload > "$WORK/fw4-reload.log" 2>&1; then
    rollback "firewall reload failed"
fi
sleep 1

health_fail=""
fw4 check > "$WORK/fw4-recheck.log" 2>&1 || health_fail="fw4 check after reload"
nft list chain inet fw4 direct_generated_guardrail >/dev/null 2>&1 || health_fail="direct_generated_guardrail missing"
nft list set inet fw4 direct_opencode_v4 >/dev/null 2>&1 || health_fail="direct_opencode_v4 missing"
nft list set inet fw4 direct_tailscale_v4 >/dev/null 2>&1 || health_fail="direct_tailscale_v4 missing"
nft list set inet fw4 cn_ipv4 >/dev/null 2>&1 || health_fail="cn_ipv4 missing"
cn_bytes="$(nft list set inet fw4 cn_ipv4 2>/dev/null | wc -c)"
[ "${cn_bytes:-0}" -gt 1000 ] || health_fail="cn_ipv4 looks too small"
ts_bytes="$(nft list set inet fw4 direct_tailscale_v4 2>/dev/null | wc -c)"
[ "${ts_bytes:-0}" -gt 500 ] || health_fail="direct_tailscale_v4 looks too small"
if [ "$had_default" -eq 1 ]; then
    ip route show default 2>/dev/null | grep -q . || health_fail="default route disappeared"
    if [ -n "$gw" ]; then
        ping -c 1 -W 2 "$gw" >/dev/null 2>&1 || ping -c 1 -W 2 "$gw" >/dev/null 2>&1 \
            || health_fail="WAN gateway ping failed"
    fi
fi
if [ -n "$health_fail" ]; then
    rollback "$health_fail"
fi

manifest_summary="$(sed -n 's/^cn_prefixes=/cn_prefixes=/p; s/^opencode_v4=/opencode_v4=/p; s/^tailscale_v4_count=/tailscale_v4_count=/p; s/^tailscale_v6_count=/tailscale_v6_count=/p' "$STAGE/manifest.txt" | tr '\n' ' ')"
log "SUCCESS: applied policy data ($manifest_summary) backup=$backup_dir"

{
    echo "time=$(date -Is 2>/dev/null || date)"
    echo "bundle_sha256=$(awk 'NR==1 {print $1}' "$BUNDLE_SHA")"
    echo "backup=$backup_dir"
    cat "$STAGE/manifest.txt"
} > "$STATE_FILE.tmp" && chmod 600 "$STATE_FILE.tmp" 2>/dev/null || true
mv "$STATE_FILE.tmp" "$STATE_FILE" 2>/dev/null || true

count=0
for old in $(ls -1dt "$BACKUP_ROOT"/* 2>/dev/null); do
    count=$((count + 1))
    if [ "$count" -gt "$KEEP_BACKUPS" ]; then
        rm -rf "$old"
    fi
done

exit 0
