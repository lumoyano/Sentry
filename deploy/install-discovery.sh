#!/bin/sh
# Run as the supervised Pi user from a release linked at ~/sentry-wifi/current.
set -eu
if [ "$#" -eq 0 ]; then
    set -- wlan0
fi
for interface do
    case "$interface" in
        wlan0|eth0) ;;
        *) printf '%s\n' 'Choose wlan0, eth0, or both.' >&2; exit 2 ;;
    esac
done
release=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
install -D -m 0644 "$release/deploy/systemd/sentry-admin-discovery@.service" \
    "$HOME/.config/systemd/user/sentry-admin-discovery@.service"
systemctl --user daemon-reload
for interface do
    systemctl --user enable "sentry-admin-discovery@$interface.service"
    systemctl --user restart "sentry-admin-discovery@$interface.service"
done
