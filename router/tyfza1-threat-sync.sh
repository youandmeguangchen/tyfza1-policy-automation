#!/bin/sh
# TYFZA1 threat-data sync: fetch signed threat bundle from GitHub raw/mirrors,
# verify SHA-256, stage, apply bad-destination nft set + DPI blocked domains,
# validate, and automatically roll back on any failure.
#
# Config (optional): /etc/tyfza1-threat-sync.conf
#   REPO_BASE_URLS='https://raw.githubusercontent.com/youandmeguangchen/tyfza1-policy-automation/main/dist ...'
#   DPI_DOMAIN_ALLOWLIST='opencode.ai ...'   # router-local exceptions, never stored in the public repo
#
# This script is intentionally dependency-light for OpenWrt/BusyBox ash.

set -u

CONF="${TYFZA1_THREAT_SYNC_CONF:-/etc/tyfza1-threat-sync.conf}"
if [ -r "$CONF" ]; then
    # shellcheck disable=SC1090
    . "$CONF"
fi

: "${REPO_BASE_URLS:=https://raw.githubusercontent.com/youandmeguangchen/tyfza1-policy-automation/main/dist https://cdn.jsdelivr.net/gh/youandmeguangchen/tyfza1-policy-automation@main/dist https://github.com/youandmeguangchen/tyfza1-policy-automation/raw/main/dist}"
: "${NFT_DIR:=/etc/nftables.d}"
: "${UCI_PACKAGE:=rtl9617c_qos_v2}"
: "${DPI_SECTION_PREFIX:=tyfza1_bad_domains}"
: "${DPI_SECTION_NAME:=tyfza1-malware-domains}"
: "${DPI_SECTION_CHUNK:=500}"
: "${DPI_DOMAIN_ALLOWLIST:=}"
: "${QOS_INIT:=/etc/init.d/rtl9617c-qos-v2}"
: "${FIREWALL_INIT:=/etc/init.d/firewall}"
: "${BACKUP_ROOT:=/root/tyfza1-threat-sync-backups}"
: "${STATE_FILE:=/root/tyfza1-threat-sync.last-success}"
: "${LOG_FILE:=/var/log/tyfza1-threat-sync.log}"
: "${LOCK_FILE:=/var/lock/tyfza1-threat-sync.lock}"
: "${KEEP_BACKUPS:=10}"
: "${HTTP_CONNECT_TIMEOUT:=6}"
: "${HTTP_MAX_TIME:=20}"
: "${DPI_WAIT_SECONDS:=20}"

BUNDLE_NAME="tyfza1-threat-bundle.tar.gz"
TARGET_FILE="16-bad-dst.nft"
UCI_CONFIG="/etc/config/$UCI_PACKAGE"
WORK=""

sort_unique_in_place() {
    file="$1"
    tmp="$file.tmp.$$"
    if sort -u "$file" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$file"
    else
        rm -f "$tmp"
        return 1
    fi
}

log() {
    msg="$(date -Is 2>/dev/null || date) $*"
    printf '%s\n' "$msg" >> "$LOG_FILE" 2>/dev/null || true
    logger -t tyfza1-threat-sync "$*" 2>/dev/null || true
}

die() {
    log "ERROR: $*"
    printf '%s\n' "tyfza1-threat-sync: $*" >&2
    exit 1
}

cleanup() {
    [ -n "$WORK" ] && [ -d "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
if ! flock -n 9; then
    log "another threat sync is already running; exiting"
    exit 0
fi

for cmd in curl tar sha256sum awk grep sed nft fw4 flock uci; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing required command: $cmd"
done

WORK="$(mktemp -d /tmp/tyfza1-threat-sync.XXXXXX)" || die "mktemp failed"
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
[ "$downloaded" -eq 1 ] || die "download/checksum failed across all mirrors; keeping existing threat files"

list_ok=1
entries="$(tar -tzf "$BUNDLE" 2>/dev/null | LC_ALL=C sort)" || list_ok=0
expected_entries="$(printf '%s\n' "$TARGET_FILE" dpi-block-domains.txt manifest.txt | LC_ALL=C sort)"
if [ "$list_ok" -ne 1 ] || [ "$entries" != "$expected_entries" ]; then
    die "unexpected bundle contents; refusing to extract"
fi

tar -xzf "$BUNDLE" -C "$STAGE" || die "bundle extraction failed"
for f in "$TARGET_FILE" dpi-block-domains.txt manifest.txt; do
    [ -s "$STAGE/$f" ] || die "missing/empty bundle file: $f"
done

check_manifest_hash() {
    key="$1"
    file="$2"
    expected="$(sed -n "s/^${key}=//p" "$STAGE/manifest.txt" | head -n 1)"
    actual="$(sha256sum "$STAGE/$file" | awk '{print $1}')"
    [ -n "$expected" ] && [ "$expected" = "$actual" ]
}
check_manifest_hash bad_dst_nft_sha256 "$TARGET_FILE" || die "manifest bad_dst_nft_sha256 mismatch"
check_manifest_hash dpi_domains_sha256 dpi-block-domains.txt || die "manifest dpi_domains_sha256 mismatch"

grep -q '^set bad_dst_v4 {' "$STAGE/$TARGET_FILE" || die "generated bad_dst set header missing"
grep -q '^chain bad_dst_enforce {' "$STAGE/$TARGET_FILE" || die "generated bad_dst chain header missing"
grep -q 'priority filter - 10' "$STAGE/$TARGET_FILE" || die "generated bad_dst chain priority missing"
if grep -Ev '^(#|$)' "$STAGE/dpi-block-domains.txt" | grep -Eqv '^[a-z0-9.-]+$'; then
    die "invalid characters in generated DPI domain list"
fi

# Filter router-local DPI allowlist entries/subdomains before applying UCI.
domains_file="$WORK/dpi-domains.filtered"
: > "$domains_file"
lower_allow="$(printf '%s' "$DPI_DOMAIN_ALLOWLIST" | tr 'A-Z' 'a-z')"
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        ''|'#'*) continue ;;
    esac
    keep=1
    for allow in $lower_allow; do
        [ -n "$allow" ] || continue
        case "$line" in
            "$allow"|*."$allow") keep=0; break ;;
        esac
    done
    if [ "$keep" -eq 1 ]; then
        printf '%s\n' "$line" >> "$domains_file"
    fi
done < "$STAGE/dpi-block-domains.txt"
sort_unique_in_place "$domains_file" || die "cannot sort filtered DPI domains"
desired_count="$(wc -l < "$domains_file" | tr -d ' ')"
manifest_dpi_count="$(sed -n 's/^dpi_domains_count=//p' "$STAGE/manifest.txt" | head -n 1)"
[ -n "$desired_count" ] && [ "$desired_count" -gt 0 ] || die "no usable DPI domains after local allowlist filter"
log "threat data staged: manifest_dpi_count=$manifest_dpi_count usable_dpi_domains=$desired_count"

list_owned_sections() {
    uci -q show "$UCI_PACKAGE" 2>/dev/null \
        | sed -n "s/^${UCI_PACKAGE}\.\(${DPI_SECTION_PREFIX}[A-Za-z0-9_]*\)=app_limit$/\1/p"
}

old_sections="$(list_owned_sections)"
current_domains="$WORK/current-dpi-domains.txt"
: > "$current_domains"
domains_match=1
old_count=0
for sid in $old_sections; do
    old_count=$((old_count + 1))
    [ "$(uci -q get "$UCI_PACKAGE.$sid.enabled" 2>/dev/null)" = "1" ] || domains_match=0
    [ "$(uci -q get "$UCI_PACKAGE.$sid.action" 2>/dev/null)" = "block" ] || domains_match=0
    [ "$(uci -q get "$UCI_PACKAGE.$sid.match_type" 2>/dev/null)" = "domain" ] || domains_match=0
    uci -q get "$UCI_PACKAGE.$sid.domains" 2>/dev/null | tr ' ' '\n' >> "$current_domains" || true
done
current_raw_count="$(grep -cv '^$' "$current_domains" 2>/dev/null || true)"
[ -n "$current_raw_count" ] || current_raw_count=0
sort_unique_in_place "$current_domains" 2>/dev/null || true
desired_hash="$(sha256sum "$domains_file" | awk '{print $1}')"
current_hash="$(sha256sum "$current_domains" | awk '{print $1}')"
if [ "$old_count" -eq 0 ] || [ "$domains_match" -ne 1 ] || [ "$current_raw_count" -ne "$desired_count" ] || [ "$desired_hash" != "$current_hash" ]; then
    dpi_changed=1
else
    dpi_changed=0
fi

nft_changed=1
if [ -f "$NFT_DIR/$TARGET_FILE" ]; then
    old_nft_hash="$(sha256sum "$NFT_DIR/$TARGET_FILE" | awk '{print $1}')"
    new_nft_hash="$(sha256sum "$STAGE/$TARGET_FILE" | awk '{print $1}')"
    [ "$old_nft_hash" = "$new_nft_hash" ] && nft_changed=0
fi

if [ "$nft_changed" -eq 0 ] && [ "$dpi_changed" -eq 0 ]; then
    log "already up to date; no changes"
    exit 0
fi
log "changes detected: nft_changed=$nft_changed dpi_changed=$dpi_changed"

if ! fw4 check > "$WORK/fw4-before.log" 2>&1; then
    cat "$WORK/fw4-before.log" >&2
    die "current fw4 check failed before change; aborting without changes"
fi
[ -r /proc/rtl9617c_dpi/status ] || die "/proc/rtl9617c_dpi/status missing; DPI health baseline unavailable"
[ -f "$UCI_CONFIG" ] || die "missing UCI config $UCI_CONFIG"

had_default=0
ip route show default 2>/dev/null | grep -q . && had_default=1
gw="$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="via") {print $(i+1); exit}}')"

backup_dir="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$backup_dir" || die "cannot create backup dir $backup_dir"
chmod 700 "$BACKUP_ROOT" "$backup_dir" 2>/dev/null || true
if [ -f "$NFT_DIR/$TARGET_FILE" ]; then
    cp "$NFT_DIR/$TARGET_FILE" "$backup_dir/$TARGET_FILE" || die "backup copy failed for $TARGET_FILE"
    chmod 600 "$backup_dir/$TARGET_FILE" 2>/dev/null || true
    printf 'present\n' > "$backup_dir/$TARGET_FILE.state"
else
    printf 'absent\n' > "$backup_dir/$TARGET_FILE.state"
fi
cp "$UCI_CONFIG" "$backup_dir/$UCI_PACKAGE.config" || die "backup copy failed for $UCI_CONFIG"
chmod 600 "$backup_dir/$UCI_PACKAGE.config" 2>/dev/null || true
cp "$STAGE/manifest.txt" "$backup_dir/new-manifest.txt" || die "backup manifest copy failed"
chmod 600 "$backup_dir/new-manifest.txt" 2>/dev/null || true

rollback() {
    reason="$1"
    log "ERROR: apply failed ($reason); rolling back previous threat files and DPI config from $backup_dir"
    if [ -f "$backup_dir/$TARGET_FILE" ]; then
        if cp "$backup_dir/$TARGET_FILE" "$NFT_DIR/.$TARGET_FILE.rollback" \
            && chmod 644 "$NFT_DIR/.$TARGET_FILE.rollback" \
            && mv "$NFT_DIR/.$TARGET_FILE.rollback" "$NFT_DIR/$TARGET_FILE"; then
            log "restored $NFT_DIR/$TARGET_FILE from backup"
        else
            log "CRITICAL: failed to restore $TARGET_FILE"
        fi
    else
        rm -f "$NFT_DIR/$TARGET_FILE"
        log "removed newly created $TARGET_FILE (did not exist before)"
    fi
    if cp "$backup_dir/$UCI_PACKAGE.config" "$UCI_CONFIG.rollback" \
        && chmod 644 "$UCI_CONFIG.rollback" \
        && mv "$UCI_CONFIG.rollback" "$UCI_CONFIG"; then
        log "restored $UCI_CONFIG from backup"
    else
        log "CRITICAL: failed to restore $UCI_CONFIG"
    fi
    if "$FIREWALL_INIT" reload > "$WORK/rollback-firewall.log" 2>&1; then
        log "rollback firewall reload rc=0"
    else
        log "WARNING: rollback firewall reload failed"
    fi
    if "$QOS_INIT" reload > "$WORK/rollback-qos.log" 2>&1; then
        log "rollback qos reload rc=0"
    else
        log "WARNING: rollback qos reload failed"
    fi
    sleep 1
    if fw4 check > "$WORK/rollback-fw4-check.log" 2>&1; then
        log "rollback fw4 check OK"
    else
        cat "$WORK/rollback-fw4-check.log" >&2
        log "CRITICAL: rollback fw4 check failed"
    fi
    cat "$WORK/fw4-check.log" 2>/dev/null >&2 || true
    cat "$WORK/fw4-reload.log" 2>/dev/null >&2 || true
    cat "$WORK/qos-reload.log" 2>/dev/null >&2 || true
    die "rolled back: $reason"
}

if [ "$nft_changed" -eq 1 ]; then
    cp "$STAGE/$TARGET_FILE" "$NFT_DIR/.$TARGET_FILE.new" || rollback "copy $TARGET_FILE failed"
    chmod 644 "$NFT_DIR/.$TARGET_FILE.new" || rollback "chmod $TARGET_FILE failed"
    mv "$NFT_DIR/.$TARGET_FILE.new" "$NFT_DIR/$TARGET_FILE" || rollback "install $TARGET_FILE failed"
    if ! fw4 check > "$WORK/fw4-check.log" 2>&1; then
        rollback "fw4 check failed after installing staged nft file"
    fi
    if ! "$FIREWALL_INIT" reload > "$WORK/fw4-reload.log" 2>&1; then
        rollback "firewall reload failed"
    fi
fi

if [ "$dpi_changed" -eq 1 ]; then
    # Delete only our owned app_limit sections; unrelated app_limit rules stay untouched.
    for sid in $old_sections; do
        uci -q delete "$UCI_PACKAGE.$sid" || rollback "failed to delete old section $sid"
    done

    awk -v outdir="$WORK" -v chunk="$DPI_SECTION_CHUNK" '
        BEGIN { n = 0; idx = 0 }
        {
            if (n == 0) {
                idx++
                f = sprintf("%s/dpi.chunk.%04d", outdir, idx)
                printf "" > f
            }
            print $0 >> f
            n++
            if (n >= chunk) n = 0
        }
        END { printf "%d\n", idx > (outdir "/dpi.chunk.count") }
    ' "$domains_file" || rollback "failed to split DPI domains into chunks"
    chunk_total="$(cat "$WORK/dpi.chunk.count" 2>/dev/null | tr -d ' ')"
    [ -n "$chunk_total" ] && [ "$chunk_total" -gt 0 ] || rollback "no DPI domain chunks generated"
    chunk_index=1
    while [ "$chunk_index" -le "$chunk_total" ]; do
        chunk_file="$WORK/$(printf 'dpi.chunk.%04d' "$chunk_index")"
        [ -s "$chunk_file" ] || rollback "missing DPI chunk $chunk_file"
        sid="$(printf '%s_%04d' "$DPI_SECTION_PREFIX" "$chunk_index")"
        domains_value="$(tr '\n' ' ' < "$chunk_file")"
        domains_value="${domains_value% }"
        uci set "$UCI_PACKAGE.$sid=app_limit" || rollback "failed to create UCI section $sid"
        uci set "$UCI_PACKAGE.$sid.enabled=1" || rollback "failed to set enabled for $sid"
        uci set "$UCI_PACKAGE.$sid.action=block" || rollback "failed to set action for $sid"
        uci set "$UCI_PACKAGE.$sid.match_type=domain" || rollback "failed to set match_type for $sid"
        uci set "$UCI_PACKAGE.$sid.name=$DPI_SECTION_NAME" || rollback "failed to set name for $sid"
        uci set "$UCI_PACKAGE.$sid.domains=$domains_value" || rollback "failed to set domains for $sid"
        chunk_index=$((chunk_index + 1))
    done
    uci commit "$UCI_PACKAGE" || rollback "uci commit failed"
    if ! "$QOS_INIT" reload > "$WORK/qos-reload.log" 2>&1; then
        rollback "qos-v2 reload failed"
    fi
fi

sleep 1

health_fail=""
fw4 check > "$WORK/fw4-recheck.log" 2>&1 || health_fail="fw4 check after apply failed"
nft list chain inet fw4 bad_dst_enforce >/dev/null 2>&1 || health_fail="bad_dst_enforce chain missing"
nft list set inet fw4 bad_dst_v4 >/dev/null 2>&1 || health_fail="bad_dst_v4 set missing"
bad_bytes="$(nft list set inet fw4 bad_dst_v4 2>/dev/null | wc -c)"
[ "${bad_bytes:-0}" -gt 1000 ] || health_fail="bad_dst_v4 set looks too small"
if [ "$had_default" -eq 1 ]; then
    ip route show default 2>/dev/null | grep -q . || health_fail="default route disappeared"
    if [ -n "$gw" ]; then
        ping -c 1 -W 2 "$gw" >/dev/null 2>&1 || ping -c 1 -W 2 "$gw" >/dev/null 2>&1 \
            || health_fail="WAN gateway ping failed"
    fi
fi

# Verify DPI kernel accepted the exact number of blocked domain rules and preserved policy toggles.
status_file="/proc/rtl9617c_dpi/status"
got_blocks=""
waited=0
while [ "$waited" -lt "$DPI_WAIT_SECONDS" ]; do
    if [ -r "$status_file" ]; then
        got_blocks="$(sed -n 's/^blocked_dom_rules=//p' "$status_file" | head -n 1)"
        [ "$got_blocks" = "$desired_count" ] && break
    fi
    sleep 1
    waited=$((waited + 1))
done
[ "$got_blocks" = "$desired_count" ] || health_fail="DPI blocked_dom_rules mismatch expected=$desired_count got=${got_blocks:-missing}"
status_snapshot="$(cat "$status_file" 2>/dev/null || true)"
for expected_line in "enabled=1" "anti_bt=1" "audit_enabled=1"; do
    printf '%s\n' "$status_snapshot" | grep -Fxq "$expected_line" || health_fail="DPI status lost $expected_line"
done

if [ -n "$health_fail" ]; then
    rollback "$health_fail"
fi

evicted_note=""
if [ "$nft_changed" -eq 1 ] && command -v conntrack >/dev/null 2>&1; then
    evicted=0
    bad_ips="$(sed -n '/^set bad_dst_v4 {/,/^}/p' "$STAGE/$TARGET_FILE" \
        | sed -n '/elements = {/,/^\t}/p' \
        | tr ' ,\t\r{}' '\n' \
        | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | sort -u)"
    for ip in $bad_ips; do
        conntrack -D -d "$ip" >/dev/null 2>&1 || true
        conntrack -D -s "$ip" >/dev/null 2>&1 || true
        evicted=$((evicted + 1))
    done
    evicted_note=" conntrack_eviction_ips=$evicted"
    log "requested conntrack eviction for $evicted bad_dst IPs (removes matching offloaded flows)"
fi

manifest_summary="$(sed -n 's/^bad_dst_count=/bad_dst_count=/p; s/^dpi_domains_count=/dpi_domains_count=/p' "$STAGE/manifest.txt" | tr '\n' ' ')"
log "SUCCESS: applied threat data ($manifest_summary usable_dpi_domains=$desired_count) backup=$backup_dir"

{
    echo "time=$(date -Is 2>/dev/null || date)"
    echo "bundle_sha256=$(awk 'NR==1 {print $1}' "$BUNDLE_SHA")"
    echo "backup=$backup_dir"
    echo "usable_dpi_domains=$desired_count"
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
