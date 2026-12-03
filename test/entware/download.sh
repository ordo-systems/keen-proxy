#!/bin/sh
# Bounded downloads for Entware test provisioning. run.sh sources this file on
# the host and topology.sh in the container. curl --retry repeats only transient
# transfer failures: a timeout, a failed name lookup, a refused connection, or
# HTTP 408, 429, 500, 502, 503 or 504. Any other error, such as a local write
# failure (curl status 23) or HTTP 404, returns curl's status at once.

# Downloads URL $1 to file $2.
download() {
    curl -fsSL --retry 5 --retry-connrefused --retry-max-time 300 \
        --connect-timeout 10 --max-time 120 "$1" -o "$2"
}
