#!/usr/bin/env bash
# Use a private resolver mount and loopback network. The resolver changes after one A answer.
set -euo pipefail
if [[ $# == 0 ]]; then
    binary=$(cargo test --frozen -p ve-http --lib --no-run --message-format json |
        python3 -c 'import json,sys; [exe]=[x["executable"] for x in map(json.loads,sys.stdin) if x.get("executable")]; print(exe)')
    launch=(sudo /usr/bin/unshare --mount --net --propagation private)
else
    binary=$1
    launch=(unshare -Urnm --propagation private)
fi
resolver=$(mktemp)
nss=$(mktemp)
trap 'rm -f -- "$resolver" "$nss"' EXIT
printf 'hosts: dns\n' >"$nss"
printf 'nameserver 127.0.0.1\noptions attempts:1 timeout:1\n' >"$resolver"
"${launch[@]}" /bin/sh -ec '
    /usr/sbin/ip link set lo up
    /usr/sbin/ip address add 11.22.33.44/32 dev lo
    /usr/bin/mount --bind "$5" /etc/resolv.conf
    /usr/bin/mount --bind "$7" /etc/nsswitch.conf
    test ! -S /var/run/nscd/socket && test ! -S /run/nscd/socket || exit 1
    export VE_PARENT_NET="$3"
    if [ "$6" = 0 ]; then
        exec /usr/bin/setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs \
            --inh-caps=+net_bind_service --ambient-caps=+net_bind_service \
            /usr/bin/python3 tools/isolated.py "$4"
    fi
    exec python3 tools/isolated.py "$4"
' sh "$(id -u)" "$(id -g)" "$(readlink /proc/self/ns/net)" "$binary" "$resolver" "$#" "$nss"
