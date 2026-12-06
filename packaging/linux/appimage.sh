#!/bin/sh
# Builds the Keyclave AppImage: one executable file holding the binary, its
# desktop entry and the app icon, so that a single download shows the icon in
# launchers, the taskbar and alt-tab without a system-wide install.
#
#   packaging/linux/appimage.sh <amd64|arm64> <version> <binary> <out.AppImage>
#
# appimagetool and the AppImage type 2 runtime are pinned below by version and
# SHA-256, and downloaded into ${XDG_CACHE_HOME:-$HOME/.cache}/keyclave/appimage
# when they are missing. APPIMAGE_CACHE moves that directory; APPIMAGETOOL and
# APPIMAGE_RUNTIME name local copies, for an offline build.
set -eu

APPIMAGETOOL_VERSION=1.9.1
APPIMAGETOOL_SHA256_X86_64=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
APPIMAGETOOL_SHA256_AARCH64=f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158
RUNTIME_TAG=20251108
RUNTIME_SHA256_X86_64=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
RUNTIME_SHA256_AARCH64=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444

usage() {
	echo "usage: $0 <amd64|arm64> <version> <binary> <output.AppImage>" >&2
	exit 2
}

[ $# -eq 4 ] || usage

target=$1
version=$2
binary=$3
out=$4

# appimagetool names the architectures x86_64 and aarch64.
case $target in
amd64) arch=x86_64 ;;
arm64) arch=aarch64 ;;
*) usage ;;
esac
case $arch in
x86_64) runtime_sha256=$RUNTIME_SHA256_X86_64 ;;
aarch64) runtime_sha256=$RUNTIME_SHA256_AARCH64 ;;
esac

cache=${APPIMAGE_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/keyclave/appimage}

sha256() { # file
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

fetch() { # url dest
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"
	else
		wget -q -t 3 -O "$2" "$1"
	fi
}

# fetch_verified downloads url to dest, or keeps the copy already there, and
# fails rather than leave a truncated or unexpected file behind.
fetch_verified() { # url dest sha256
	if [ -f "$2" ] && [ "$(sha256 "$2")" = "$3" ]; then
		return 0
	fi
	mkdir -p "$(dirname -- "$2")"
	rm -f "$2.part"
	fetch "$1" "$2.part"
	sum=$(sha256 "$2.part")
	if [ "$sum" != "$3" ]; then
		rm -f "$2.part"
		echo "appimage: sha256 of $1 is $sum, want $3" >&2
		exit 1
	fi
	mv -f "$2.part" "$2"
}

ensure_appimagetool() {
	[ -n "${APPIMAGETOOL:-}" ] && return 0
	case $(uname -m) in
	x86_64 | amd64)
		host=x86_64
		sha=$APPIMAGETOOL_SHA256_X86_64
		;;
	aarch64 | arm64)
		host=aarch64
		sha=$APPIMAGETOOL_SHA256_AARCH64
		;;
	*)
		echo "appimage: no appimagetool for host $(uname -m); set APPIMAGETOOL" >&2
		exit 1
		;;
	esac

	dir=$cache/appimagetool-$APPIMAGETOOL_VERSION-$host
	APPIMAGETOOL=$dir/squashfs-root/usr/bin/appimagetool
	[ -x "$APPIMAGETOOL" ] && return 0

	appimage=$dir/appimagetool-$host.AppImage
	fetch_verified \
		"https://github.com/AppImage/appimagetool/releases/download/$APPIMAGETOOL_VERSION/appimagetool-$host.AppImage" \
		"$appimage" "$sha"
	chmod +x "$appimage"
	# Runners and containers often lack FUSE: extract the tool instead of
	# executing its mount.
	(cd "$dir" && rm -rf squashfs-root && "./appimagetool-$host.AppImage" --appimage-extract >/dev/null)
}

ensure_runtime() {
	[ -n "${APPIMAGE_RUNTIME:-}" ] && return 0
	APPIMAGE_RUNTIME=$cache/runtime-$RUNTIME_TAG-$arch
	fetch_verified "https://github.com/AppImage/type2-runtime/releases/download/$RUNTIME_TAG/runtime-$arch" \
		"$APPIMAGE_RUNTIME" "$runtime_sha256"
}

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
appdir=${APPDIR:-$root/build/appimage/$arch/Keyclave.AppDir}

rm -rf "$appdir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/applications"

# The app, and the script that runs it.
install -m755 "$binary" "$appdir/usr/bin/keyclave"
install -m755 "$root/packaging/linux/AppRun" "$appdir/AppRun"

# The desktop entry, both as the AppImage's own (the copy desktop-integration
# tools such as Gear Lever install) and at the place a system install uses.
install -m644 "$root/packaging/linux/keyclave.desktop" "$appdir/keyclave.desktop"
install -m644 "$root/packaging/linux/keyclave.desktop" "$appdir/usr/share/applications/keyclave.desktop"

# The icon in every size the hicolor theme asks for, so the Icon=keyclave of
# the desktop entry resolves on the host once the entry is integrated.
for png in "$root"/packaging/linux/icons/keyclave-*.png; do
	size=${png##*/keyclave-}
	size=${size%.png}
	install -Dm644 "$png" "$appdir/usr/share/icons/hicolor/$size/apps/keyclave.png"
done
install -m644 "$root/packaging/linux/icons/keyclave-256x256.png" "$appdir/keyclave.png"
ln -sf keyclave.png "$appdir/.DirIcon"

# The system-wide pieces an AppImage cannot install itself: a user copies
# them from /usr/share/keyclave inside the image (or from the tarball).
docs=$appdir/usr/share/keyclave
install -Dm644 "$root/packaging/linux/io.keyclave.policy" "$docs/io.keyclave.policy"
install -Dm644 "$root/packaging/linux/99-keyclave-tpm.rules" "$docs/99-keyclave-tpm.rules"
install -Dm644 "$root/packaging/linux/keyclave.service" "$docs/keyclave.service"
install -Dm644 "$root/README.md" "$docs/README.md"

ensure_appimagetool

# appimagetool shells out to desktop-file-validate, which the pinned bundle
# carries next to itself: put that directory on PATH so a bare runner needs no
# desktop-file-utils installed.
PATH=$(dirname -- "$APPIMAGETOOL"):$PATH
export PATH
if ! command -v desktop-file-validate >/dev/null 2>&1; then
	echo "appimage: desktop-file-validate is missing; install desktop-file-utils, or set APPIMAGETOOL to the appimagetool bundle" >&2
	exit 1
fi

ensure_runtime

mkdir -p "$(dirname -- "$out")"
ARCH=$arch VERSION=$version "$APPIMAGETOOL" --no-appstream --runtime-file "$APPIMAGE_RUNTIME" "$appdir" "$out"
echo "appimage: built $out"
