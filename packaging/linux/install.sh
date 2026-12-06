#!/bin/sh
# Installs Keyclave for the current user, without root: the executable in
# ~/.local/bin, the desktop entry in ~/.local/share/applications, the app icon
# in the hicolor icon theme, and the systemd user unit.
#
#   tar -xzf keyclave_<version>_linux_<arch>.tar.gz
#   cd keyclave_<version>_linux_<arch>
#   ./install.sh
#
# PREFIX=/usr/local sh install.sh installs under another prefix (as root).
#
# The desktop entry, the icon and StartupWMClass are what make launchers,
# taskbars and alt-tab show the Keyclave icon instead of a generic one.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-$HOME/.local}
share=$prefix/share
icons=$share/icons/hicolor
config=${XDG_CONFIG_HOME:-$HOME/.config}

install -Dm755 "$here/keyclave" "$prefix/bin/keyclave"
install -Dm644 "$here/packaging/linux/keyclave.desktop" "$share/applications/keyclave.desktop"
install -Dm644 "$here/packaging/linux/keyclave.service" "$config/systemd/user/keyclave.service"
sed -i "s|/usr/local/bin/keyclave|$prefix/bin/keyclave|g" "$config/systemd/user/keyclave.service"

for png in "$here"/packaging/linux/icons/keyclave-*.png; do
	size=${png##*/keyclave-}
	size=${size%.png}
	install -Dm644 "$png" "$icons/$size/apps/keyclave.png"
done

# Refresh the launcher and icon caches so the entry and its icon show up.
update-desktop-database "$share/applications" >/dev/null 2>&1 || true
gtk-update-icon-cache -f -t "$icons" >/dev/null 2>&1 || true

echo "Installed keyclave to $prefix/bin/keyclave with its desktop entry and icons."
echo "As root, copy packaging/linux/io.keyclave.policy and packaging/linux/99-keyclave-tpm.rules"
echo "into place to enable native Polkit prompts and non-root /dev/tpmrm0 access."
