#!/bin/sh
# Android 15/16 local, read-only security posture and inventory report.
# Run with: bash android-15-16-audit.sh adb|rish|direct
set -u
umask 077

mode=${1:-adb}
case "$mode" in
    adb|rish|direct) ;;
    *) printf 'Usage: %s adb|rish|direct\n' "$0" >&2; exit 2 ;;
esac
if [ "$mode" != direct ] && ! command -v "$mode" >/dev/null 2>&1; then
    printf 'Required transport unavailable: %s\n' "$mode" >&2
    exit 2
fi
report=$(mktemp "${HOME:-.}/android-audit-$(date +%Y%m%d-%H%M%S).XXXXXX") || exit 2

payload=$(cat <<'ANDROID'
# Everything below runs on the selected Android device.
section() { printf '\n=== %s ===\n' "$1"; }
risk() { printf '[%s] %s\n' "$1" "$2"; }

run() {
    printf '\n$'
    printf ' %s' "$@"
    printf '\n'
    "$@" 2>&1
    status=$?
    if [ "$status" -ne 0 ]; then
        risk UNKNOWN "Command unavailable, denied or failed (exit $status)."
    fi
}
prop() {
    value=$(getprop "$1" 2>/dev/null)
    printf '%s = %s\n' "$1" "${value:-UNKNOWN}"
}
setting() {
    value=$(settings get "$1" "$2" 2>&1)
    if [ "$?" -ne 0 ]; then
        risk UNKNOWN "$1/$2 could not be read."
    else
        printf '%s/%s = %s\n' "$1" "$2" "${value:-UNKNOWN}"
    fi
}
expect() {
    actual=$(getprop "$1" 2>/dev/null)
    case "$actual" in
        '') risk UNKNOWN "$1 unavailable" ;;
        "$2") risk PASS "$1 = $actual" ;;
        *) risk REVIEW "$1 = $actual (expected $2 on stock production devices)" ;;
    esac
}
read_setting() {
    settings get "$1" "$2" 2>/dev/null || printf 'UNKNOWN'
}

section "Execution context"
sdk=$(getprop ro.build.version.sdk 2>/dev/null)
case "$sdk" in
    35|36) risk PASS "Android 15/16 SDK $sdk" ;;
    '') risk UNKNOWN "Not an Android shell or SDK inaccessible"; exit 3 ;;
    *) risk REVIEW "SDK $sdk is outside the tested target range" ;;
esac
run date -u
run id -u
run id -Z
case "$(id -u)" in
    2000) risk INFO "Authorized Android shell UID 2000" ;;
    0) risk REVIEW "Root context; not required for this audit" ;;
    *) risk UNKNOWN "App-level UID; some inventory may be restricted" ;;
esac

section "Device and firmware"
for p in ro.product.manufacturer ro.product.brand ro.product.model \
    ro.product.device ro.hardware ro.soc.manufacturer ro.soc.model \
    ro.product.cpu.abi ro.build.version.release ro.build.version.sdk \
    ro.build.version.security_patch ro.vendor.build.security_patch \
    ro.build.display.id ro.build.fingerprint ro.build.type ro.build.tags; do
    prop "$p"
done
run uname -r
patch=$(getprop ro.build.version.security_patch 2>/dev/null)
patch_epoch=$(date -d "$patch" +%s 2>/dev/null)
now_epoch=$(date +%s 2>/dev/null)
case "$patch_epoch:$now_epoch" in
    *[!0-9:]*|:*|*:) risk UNKNOWN "Patch age not calculated" ;;
    *)
        days=$(( (now_epoch - patch_epoch) / 86400 ))
        if [ "$days" -lt 0 ]; then
            risk REVIEW "Patch date appears in the future; verify clock and build"
        elif [ "$days" -gt 90 ]; then
            risk REVIEW "Reported Android patch date is $days days old; check OEM updates"
        else
            risk INFO "Reported Android patch age: $days days; not a vulnerability assessment"
        fi ;;
esac

section "Boot integrity and security controls"
expect ro.boot.verifiedbootstate green
expect ro.boot.vbmeta.device_state locked
expect ro.boot.flash.locked 1
expect ro.secure 1
expect ro.debuggable 0
expect ro.build.type user
expect ro.build.tags release-keys
prop ro.boot.veritymode
prop ro.crypto.state
prop ro.crypto.type
case "$(getenforce 2>/dev/null)" in
    Enforcing) risk PASS "SELinux enforcing" ;;
    Permissive|Disabled) risk REVIEW "SELinux enforcement not active" ;;
    *) risk UNKNOWN "SELinux state unavailable" ;;
esac

section "Device management and profiles"
run pm list users
run dpm list-owners
risk INFO "Review unfamiliar owners against expected work, vault and enterprise profiles."

section "Application inventory"
run pm list packages -s
run pm list packages -3
run pm list packages -d
risk INFO "Package presence alone is not evidence of compromise."

section "Privileged user-facing access"
for k in enabled_accessibility_services enabled_notification_listeners \
    default_input_method always_on_vpn_app always_on_vpn_lockdown; do
    setting secure "$k"
done
risk INFO "Check enabled services and VPN against your own intended configuration."

section "Debugging and provisioning"
for k in adb_enabled adb_wifi_enabled development_settings_enabled device_provisioned; do
    setting global "$k"
done
setting secure user_setup_complete
for k in adb_enabled adb_wifi_enabled; do
    case "$(read_setting global "$k")" in
        1) risk REVIEW "$k enabled; expected while auditing via ADB or Shizuku" ;;
        0) risk PASS "$k disabled" ;;
        *) risk UNKNOWN "$k not confirmed" ;;
    esac
done

section "Network configuration"
for k in airplane_mode_on wifi_on mobile_data private_dns_mode \
    private_dns_specifier http_proxy global_http_proxy_host \
    global_http_proxy_port global_proxy_pac_url; do
    setting global "$k"
done
run ls /sys/class/net
case "$(read_setting global private_dns_mode)" in
    off) risk REVIEW "Private DNS disabled; verify intended DNS privacy" ;;
    hostname) risk INFO "Explicit Private DNS configured; reachability not tested" ;;
    opportunistic) risk INFO "Automatic Private DNS" ;;
    *) risk UNKNOWN "Private DNS mode not confirmed" ;;
esac
for k in http_proxy global_http_proxy_host global_proxy_pac_url; do
    case "$(read_setting global "$k")" in
        null|''|:0) ;;
        UNKNOWN) risk UNKNOWN "$k could not be read" ;;
        *) risk REVIEW "$k is configured; verify it is intentional" ;;
    esac
done

section "System and Conscrypt CA inventory (SHA-256 file hashes)"
for dir in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    printf '\nStore: %s\n' "$dir"
    if [ ! -d "$dir" ] || [ ! -r "$dir" ] || [ ! -x "$dir" ]; then
        risk UNKNOWN "Store unavailable or inaccessible"
        continue
    fi
    count=0
    for cert in "$dir"/*; do
        [ -f "$cert" ] || continue
        count=$((count + 1))
        if ! sha256sum "$cert" 2>/dev/null; then
            risk UNKNOWN "Could not hash ${cert##*/}"
        fi
    done
    printf 'Files enumerated: %s\n' "$count"
    [ "$count" -gt 0 ] || risk UNKNOWN "No readable CA files enumerated"
done
risk INFO "File hashes are not X.509 DER fingerprints or a trust verdict."
risk UNKNOWN "Per-user CA stores and app-specific CAs are not verified. Review Trusted credentials in Settings for each profile."

section "Memory, storage and power"
run grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
run cat /proc/swaps
run df -h /data
run dumpsys battery
prop persist.sys.zram_wb_supported
prop persist.sys.ramboost_ai_size_supported
prop persist.vendor.duraspeed.support

section "Completion"
risk INFO "PASS = expected observable value; REVIEW = investigate with context."
risk INFO "UNKNOWN = missing or inaccessible evidence; never equivalent to PASS."
risk INFO "This is a point-in-time local assessment, not hardware-backed attestation."
printf 'AUDIT_COMPLETE\n'
ANDROID
)

printf 'Selected transport: %s\nWriting local report: %s\n' "$mode" "$report"
case "$mode" in
    adb) adb shell "$payload" >"$report" 2>&1 ;;
    rish) rish -c "$payload" >"$report" 2>&1 ;;
    direct) /system/bin/sh -c "$payload" >"$report" 2>&1 ;;
esac
rc=$?
cat "$report"
printf '\n=== Review and coverage summary ===\n'
grep -E '^\[(REVIEW|UNKNOWN)\]' "$report" || :
printf '\nReport: %s\n' "$report"
if [ "$rc" -ne 0 ] || ! grep -q '^AUDIT_COMPLETE' "$report"; then
    printf 'Audit did not complete; check transport and report.\n' >&2
    exit 1
fi
