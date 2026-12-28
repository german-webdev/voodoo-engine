#!/usr/bin/env bash
# No fallback to the host network. Use unprivileged user namespaces where available.
set -euo pipefail
export VE_PARENT_NET
VE_PARENT_NET=$(readlink /proc/self/ns/net)
exec unshare -Urn sh -ec '
    ip link set lo up
    exec setpriv --bounding-set=-all --no-new-privs python3 -B lab/bt_isolated.py
'
