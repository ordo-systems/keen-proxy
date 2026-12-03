#!/bin/sh
# Bounded opkg reruns for Entware provisioning. topology.sh sources this file.
# Only an invocation whose sole errors are failed feed downloads is rerun. Any
# other error, such as a failed postinst script, ends provisioning with
# opkg's own status. A rerun could otherwise find a broken package already
# installed and report success.

# Succeeds when the opkg stderr in $1 reports a failed network download and
# nothing else, and the opkg stdout in $2 reports no package missing from the
# index. Only GNU Wget statuses 4 (network failure) and 8 (server error
# response) count as network failures; a local error such as status 3 (file
# I/O) or a missing package cannot recover by rerunning against the same index.
# Both logs are read as text (-a) so binary script output cannot hide a line,
# and a rerun requires grep -v to exit 1 (no other line), not 2 (read error).
opkg_only_download_failed() {
    grep -a -q '^ \* opkg_download: Failed to download ' "$1" || return 1
    ! grep -a -q '^Unknown package ' "$2" || return 1
    rejected=0
    grep -a -q -v \
        -e '^$' \
        -e '^Collected errors:$' \
        -e '^ \* opkg_download: Failed to download .*, wget returned [48]\.$' \
        -e '^ \* opkg_download: Check your network settings and connectivity\.$' \
        -e "^ \\* opkg_install_pkg: Failed to download [^ ]*\\. Perhaps you need to run 'opkg update'?$" \
        -e '^ \* opkg_install_cmd: Cannot install package [^ ]*\.$' \
        "$1" || rejected=$?
    [ "$rejected" -eq 1 ]
}

# Runs opkg with the provisioning wgetrc. A failed download is rerun up to
# three times, 15, 30 and 45 seconds apart; opkg skips installed packages.
# OPKG and KP_OPKG_TMP replace the feed binary and work directory in tests.
opkg_fetch() {
    tmp=${KP_OPKG_TMP:-/opt/tmp}
    attempt=1
    while :; do
        status=0
        WGETRC=$tmp/entware.wgetrc "${OPKG:-/opt/bin/opkg}" "$@" \
            >"$tmp/opkg.out" 2>"$tmp/opkg.err" || status=$?
        cat "$tmp/opkg.out"
        cat "$tmp/opkg.err" >&2
        [ "$status" -eq 0 ] && return 0
        if [ "$attempt" -ge 4 ] || ! opkg_only_download_failed "$tmp/opkg.err" "$tmp/opkg.out"; then
            echo "opkg $* failed with status $status" >&2
            return "$status"
        fi
        echo "opkg $* could not download from the feed (attempt $attempt); retrying in $((attempt * 15))s" >&2
        sleep $((attempt * 15))
        attempt=$((attempt + 1))
    done
}
