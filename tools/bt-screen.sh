#!/usr/bin/env bash
# The reference controls and each candidate run share a fresh loopback network.
set -euo pipefail
export VE_PARENT_NET
VE_PARENT_NET=$(readlink /proc/self/ns/net)
exec unshare -Urn sh -ec '
    ip link set lo up
    exec setpriv --bounding-set=-all --no-new-privs python3 -B lab/bt_screen.py "$@"
' screen "$@"
