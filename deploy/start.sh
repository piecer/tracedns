#!/bin/sh
set -eu
umask 077
: "${TRACEDNS_PUBLIC_ORIGIN:?Set the HTTPS origin of the reverse proxy}"
state=/var/lib/tracedns
if [ ! -f "$state/dns_config.json" ]; then
    # An empty target list would authorize removal of restored observations.
    if [ -e "$state/dns_config.json.history" ] || [ -L "$state/dns_config.json.history" ]; then
        echo 'Refusing to initialize empty targets over existing history. Restore dns_config.json.' >&2
        exit 2
    fi
    cp -n dns_config.json_example "$state/dns_config.json"
fi
set -- --config "$state/dns_config.json" --security-db "$state/security/auth.sqlite" \
       --http-host 0.0.0.0 --public-origin "$TRACEDNS_PUBLIC_ORIGIN"
if [ -n "${TRACEDNS_TRUSTED_PROXY:-}" ]; then
    set -- "$@" --trusted-proxy "$TRACEDNS_TRUSTED_PROXY"
fi
exec python dns_monitor.py "$@"
