#!/usr/bin/env bash
# Stage the build as the invoking user. Only the ephemeral network setup needs root.
set -euo pipefail
test "$(id -u)" != 0
outage=0
variants=(Outage Pause Timer Share)
scratch=
if (( $# )); then
    test "$#" = 1 && test "$1" = --outage || exit 2
    outage=1
    if [[ -n "${VE_BT_SCRATCH:-}" ]]; then
        scratch=$VE_BT_SCRATCH
        test "$(findmnt -no FSTYPE -T "$scratch")" = ext4
        test "$(findmnt -no LABEL -T "$scratch")" = VE31
        variants+=(Disk)
    fi
fi
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
test "$(uname -m)" = x86_64
if grep -qi microsoft /proc/sys/kernel/osrelease; then exit 1; fi
/usr/bin/python3 -I -c 'import sys; assert sys.version_info[:2] == (3, 12)'
cargo build --frozen -p ve-lab --example bt_trial --example bt_inspect
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
test "$(findmnt -no FSTYPE -T "$work")" = ext4
# Fetch as an ordinary user. The builder checks every input before extraction.
fetch() {
    curl --fail --silent --show-error --max-time 240 --retry 2 --proto '=https' "$1" -o "$work/$2"
}
fetch https://codeload.github.com/arvidn/libtorrent/tar.gz/87b77c039e98200e0e7625ddc5bdc55b44c7f2c1 libtorrent.tar.gz
fetch https://codeload.github.com/arvidn/try_signal/tar.gz/105cce59972f925a33aa6b1c3109e4cd3caf583d try_signal.tar.gz
fetch https://archives.boost.io/release/1.87.0/source/boost_1_87_0.tar.bz2 boost.tar.bz2
fetch https://archive.ubuntu.com/ubuntu/pool/main/p/python3.12/libpython3.12-dev_3.12.3-1_amd64.deb python.deb
fetch https://files.pythonhosted.org/packages/9d/ef/494f128ea7ec3345850bbd75d2cb7b987006fb5601c37543e8fa83e5e3d4/ziglang-0.14.1-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl zig.whl
mkdir -p "$work/binding/libtorrent"
TMPDIR="$work" /usr/bin/python3 -I -S -B tools/bt-linux.py "$work" "$work" 4 \
    "$work/binding/libtorrent/libtorrent.so" >"$work/build.log" 2>&1 || {
    echo 'Pinned Linux binding build failed'
    grep -E '^(Binding SHA256 [0-9a-f]{64}|ValueError: [a-z ]+)$' "$work/build.log" || true
    exit 1
}
if ! test -x /usr/bin/strace; then
    # Extract the distribution package locally. No installation or service changes.
    (cd "$work" && apt-get download strace && dpkg-deb -x strace_*.deb observer)
fi
echo "Ubuntu 24.04 x86_64 ext4 kernel $(uname -r)"
/usr/bin/python3 -V
sha256sum target/debug/examples/bt_trial "$work"/binding/libtorrent/*.so | cut -d' ' -f1
if ! sudo -- /usr/bin/unshare --net /bin/sh -ec '
    /usr/sbin/ip link set lo up
    exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs \
        --bounding-set=-all /usr/bin/env -i PATH="/usr/bin:/bin:$3/observer/usr/bin" \
        HOME="$3" TMPDIR="$3" VE_PARENT_NET="$4" VE_BT_OUTAGE="$5" VE_BT_SCRATCH="$6" /usr/bin/python3 -B lab/bt_admission.py \
        "$3/binding" target/debug/examples/bt_trial target/debug/examples/bt_inspect
' bt-trial "$(id -u)" "$(id -g)" "$work" "$(readlink /proc/self/ns/net)" "$outage" "$scratch" >"$work/results" 2>"$work/diagnostics"; then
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
test "$(grep -c '^Policy lab .* passed$' "$work/results")" = 15
test "$(grep -c '^Read-only lab .* passed$' "$work/results")" = 16
test "$(grep -c '^Owner seed lab .* passed$' "$work/results")" = 5
test "$(grep -c '^Seed policy lab .* passed$' "$work/results")" = 14
for mode in default off collision; do
    test "$(grep -Fxc "Seed policy lab api hybrid $mode passed" "$work/results")" = 1
done
for mode in default off manual change time ratio restart restart-stop first last satisfied; do
    test "$(grep -Fxc "Seed policy lab cli hybrid $mode passed" "$work/results")" = 1
done
for mode in resume-time pause-change; do
    test "$(grep -Fxc "Owner seed lab hybrid $mode passed" "$work/results")" = 1
done
test "$(grep -c '^Consent lab 120 seconds passed$' "$work/results")" = 1
for kind in v1 v2 hybrid; do
    if (( outage )); then
        for variant in clean invalid; do
            test "$(grep -Fxc "Drain lab $kind $variant passed" "$work/results")" = 1
            echo "Drain lab $kind $variant passed"
        done
        for variant in missing build path collision; do
            test "$(grep -Fxc "Recovery lab $kind $variant passed" "$work/results")" = 1
            echo "Recovery lab $kind $variant passed"
        done
        pattern="^Timer return $kind ms [0-9]+ [0-9]+$"
        test "$(grep -Ec "$pattern" "$work/results")" = 1
        grep -E "$pattern" "$work/results"
        for variant in "${variants[@]}"; do
            pattern="^$variant lab $kind ms ([0-9]+ ){7}retries 4 passed$"
            test "$(grep -Ec "$pattern" "$work/results")" = 1
            grep -E "$pattern" "$work/results"
        done
        for scenario in unanswered choked empty; do
            pattern="^Idle lab $kind $scenario 30[0-9]{3} passed$"
            test "$(grep -Ec "$pattern" "$work/results")" = 1
            grep -E "$pattern" "$work/results"
        done
    fi
    test "$(grep -Fxc "Tracker wait $kind passed" "$work/results")" = 1
    test "$(grep -Fxc "Owner seed lab $kind restart passed" "$work/results")" = 1
    test "$(grep -Fxc "Policy lab $kind upload-pause passed" "$work/results")" = 1
    test "$(grep -Fxc "Concurrent lab $kind passed" "$work/results")" = 1
done
echo "Privacy lab passed 120 seconds of silence and 3 concurrent transfers"
echo "Read-only lab passed 16 seed trials"
echo "Owner seed lab passed 5 restarts"
echo "Seed policy lab passed 3 API controls and 11 command trials"
echo "Tracker wait passed 3 empty-list trials"
echo "Policy lab passed 15 upload, PEX and private tracker trials"
echo "Discovery lab passed 28 tracker, DHT, privacy and transport trials"
echo "BT-02 lab passed 7 delayed selections after restart"
echo "BT-01 lab passed 40 local and 40 HTTPS inputs"
echo "BT-11 lab: 4 isolation controls, 40 initial transfers, 20 restarts, 17 refusals"
