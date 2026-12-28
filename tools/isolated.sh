#!/usr/bin/env bash
# Run only on a disposable Linux CI runner. Drop privileges before running any workspace code.
set -euo pipefail
binary=$(cargo test --frozen -p ve-http --lib --no-run --message-format json |
    python3 -c 'import json,sys; [exe]=[x["executable"] for x in map(json.loads,sys.stdin) if x.get("executable")]; print(exe)')
sudo /usr/bin/unshare --net -- /bin/sh -ec '
    /usr/sbin/ip link set lo up
    exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs \
        /usr/bin/env VE_PARENT_NET="$3" /usr/bin/python3 tools/isolated.py "$4"
' sh "$(id -u)" "$(id -g)" "$(readlink /proc/self/ns/net)" "$binary"
