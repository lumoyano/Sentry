#!/bin/sh
# Run once as root from the reviewed Sentry release on the Pi.
set -eu
if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'This installs the Pi boot service. Run it with sudo.' >&2
    exit 2
fi
if ! command -v mtype >/dev/null; then
    printf '%s\n' 'Install the Raspberry Pi OS mtools package and run this script again.' >&2
    exit 2
fi
release=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
install -D -o root -g root -m 0755 "$release/deploy/sentry-setup-usb" /usr/local/libexec/sentry-setup-usb
install -D -o root -g root -m 0644 "$release/deploy/systemd/sentry-setup-usb.service" \
    /etc/systemd/system/sentry-setup-usb.service
systemctl daemon-reload
systemctl enable --now sentry-setup-usb.service
