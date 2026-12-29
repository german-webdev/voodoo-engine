#!/usr/bin/env bash
# Stage the build as the invoking user. Only the ephemeral network setup needs root.
set -euo pipefail
test "$(id -u)" != 0
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
test "$(uname -m)" = x86_64
if grep -qi microsoft /proc/sys/kernel/osrelease; then exit 1; fi
/usr/bin/python3 -I -c 'import sys; assert sys.version_info[:2] == (3, 12)'
cargo build --frozen -p ve-lab --example bt_trial --example bt_inspect
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
test "$(findmnt -no FSTYPE -T "$work")" = ext4
wheel="$work/binding.whl"
curl --fail --silent --show-error --max-time 120 --proto '=https' \
    https://files.pythonhosted.org/packages/7a/e0/1bd6a396c2aabd7e46b0178f796677aa1063dab20427dc4c384e94268a9a/libtorrent-2.1.3-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
    -o "$wheel"
echo "ab98faefe0d2be0517767264099dec2baeee3814e2c87fa81bc9da510f0a7fc7  $wheel" | sha256sum --status -c -
/usr/bin/python3 -I -m zipfile -e "$wheel" "$work/wheel"
if ! test -x /usr/bin/strace; then
    # Extract the distribution package locally. No installation or service changes.
    (cd "$work" && apt-get download strace && dpkg-deb -x strace_*.deb observer)
fi
echo "Ubuntu 24.04 x86_64 ext4 kernel $(uname -r)"
/usr/bin/python3 -V
sha256sum target/debug/examples/bt_trial "$work"/wheel/libtorrent/*.so | cut -d' ' -f1
if ! sudo -- /usr/bin/unshare --net /bin/sh -ec '
    /usr/sbin/ip link set lo up
    exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs \
        --bounding-set=-all /usr/bin/env -i PATH="/usr/bin:/bin:$3/observer/usr/bin" \
        HOME="$3" TMPDIR="$3" VE_PARENT_NET="$4" /usr/bin/python3 -B lab/bt_admission.py \
        "$3/wheel" target/debug/examples/bt_trial target/debug/examples/bt_inspect
' bt-trial "$(id -u)" "$(id -g)" "$work" "$(readlink /proc/self/ns/net)" >"$work/results" 2>"$work/diagnostics"; then
    echo "Live BT trial failed"
    grep -Ec '^verified discovery ' "$work/results" || true
    grep -E '^BT failure (admit|prepare|run|sample|pause|recheck|shutdown)$' "$work/diagnostics" || true
    grep -Ec '^restart .* blocks' "$work/results" || true
    grep -E '^(Error: [A-Za-z]+|ValueError: [A-Za-z -]+|AssertionError)$' "$work/diagnostics" || true
    grep -E '^ValueError: (unexpected write|unclassified syscall): [a-z0-9_]+$' "$work/diagnostics" || true
    grep -Eo '^[a-zA-Z]+(Error|Exception):' "$work/diagnostics" | sort -u || true
    grep -Ec ' observed .* destinations$' "$work/results" || true
    grep -Ec 'complete [0-9]+ blocks' "$work/results" || true
    exit 1
fi
test "$(grep -c ' observed .* destinations$' "$work/results")" = 4
test "$(grep -c 'complete .* blocks' "$work/results")" = 40
test "$(grep -c '^repeat [0-9] complete .* blocks' "$work/results")" = 10
test "$(grep -c '^restart .* blocks' "$work/results")" = 20
test "$(grep -c ' refused$' "$work/results")" = 17
test "$(grep -c '^verified 40 cases 37 offline workers$' "$work/results")" = 2
test "$(grep -c '^verified delayed selection$' "$work/results")" = 7
test "$(grep -c '^verified discovery ' "$work/results")" = 28
test "$(grep -c '^Policy lab .* passed$' "$work/results")" = 12
test "$(grep -c '^Read-only lab .* passed$' "$work/results")" = 16
test "$(grep -c '^Consent lab 120 seconds passed$' "$work/results")" = 1
for kind in v1 v2 hybrid; do
    test "$(grep -Fxc "Concurrent lab $kind passed" "$work/results")" = 1
done
echo "Privacy lab passed 120 seconds of silence and 3 concurrent transfers"
echo "Read-only lab passed 16 seed trials"
echo "Policy lab passed 12 upload, PEX and private tracker trials"
echo "Discovery lab passed 28 tracker, DHT, privacy and transport trials"
echo "BT-02 lab passed 7 delayed selections after restart"
echo "BT-01 lab passed 40 local and 40 HTTPS inputs"
echo "BT-11 lab: 4 isolation controls, 40 initial transfers, 20 restarts, 17 refusals"
