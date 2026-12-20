#!/usr/bin/env bash
# Build distributable release artifacts (tar.gz + .deb) from an already-built
# GUI binary. The official renderer/preload/helper are NOT bundled: the deb
# ships scripts/extract-installer.sh so users extract them once on their own
# machine under their own Quick account.
#
# Usage: scripts/package-release.sh <version> <binary> [output-dir]
set -euo pipefail

VERSION="${1:?usage: package-release.sh <version> <binary> [output-dir]}"
BIN="${2:?path to the aws-quick-linux binary}"
OUT="${3:-dist}"
VERSION="${VERSION#v}"
NAME="aws-quick-linux"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

[ -x "$BIN" ] || { echo "error: $BIN is not an executable binary" >&2; exit 1; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# .deb (usr tree)
# ---------------------------------------------------------------------------
DEB="$WORK/${NAME}_${VERSION}_${ARCH}"
install -d "$DEB/DEBIAN" "$DEB/usr/bin" "$DEB/usr/share/applications" \
    "$DEB/usr/share/doc/$NAME" "$DEB/usr/share/aws-quick-linux" \
    "$DEB/usr/share/icons/hicolor/scalable/apps"
install -m 755 "$BIN" "$DEB/usr/bin/$NAME"
install -m 644 "$ROOT/packaging/aws-quick-linux.desktop" "$DEB/usr/share/applications/$NAME.desktop"
install -m 644 "$ROOT/packaging/aws-quick-linux.svg" "$DEB/usr/share/icons/hicolor/scalable/apps/$NAME.svg"
for size in 16 24 32 48 64 128 256; do
    install -d "$DEB/usr/share/icons/hicolor/${size}x${size}/apps"
    install -m 644 "$ROOT/packaging/icons/$NAME-${size}.png" \
        "$DEB/usr/share/icons/hicolor/${size}x${size}/apps/$NAME.png"
done
install -m 644 "$ROOT/README.md" "$DEB/usr/share/doc/$NAME/README.md"
install -m 755 "$ROOT/scripts/extract-installer.sh" "$DEB/usr/share/aws-quick-linux/extract-installer.sh"
cat > "$DEB/DEBIAN/control" <<EOF
Package: $NAME
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Sourav Routh <156894155+souravrouth5@users.noreply.github.com>
Depends: libgtk-4-1, libwebkitgtk-6.0-4
Recommends: wine64, p7zip-full, python3, curl
Description: Unofficial lightweight Linux recreation of the AWS Quick desktop shell
 Rust GTK4/WebKitGTK shell that reuses the officially extracted renderer and
 supervises the official Windows helper under Wine. The renderer and helper are
 not bundled: run
   /usr/share/aws-quick-linux/extract-installer.sh
 once (it downloads Amazon's official installer), then sign in.
EOF
# Refresh the hicolor cache so menus/docks pick up a newly installed icon.
cat > "$DEB/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi
EOF
chmod 755 "$DEB/DEBIAN/postinst"
dpkg-deb --build --root-owner-group "$DEB" "$OUT/${NAME}_${VERSION}_${ARCH}.deb" >/dev/null
# Stable alias: releases/latest/download/<name> always resolves to the newest
# release, so install docs never need a <version> placeholder.
cp "$OUT/${NAME}_${VERSION}_${ARCH}.deb" "$OUT/${NAME}_${ARCH}.deb"

# ---------------------------------------------------------------------------
# tar.gz (flat, portable tree)
# ---------------------------------------------------------------------------
TGZ="$WORK/${NAME}-${VERSION}"
install -d "$TGZ"
install -m 755 "$BIN" "$TGZ/$NAME"
install -m 644 "$ROOT/packaging/aws-quick-linux.desktop" "$TGZ/$NAME.desktop"
install -m 644 "$ROOT/packaging/aws-quick-linux.svg" "$TGZ/$NAME.svg"
install -m 644 "$ROOT/packaging/icons/$NAME-256.png" "$TGZ/$NAME.png"
install -m 755 "$ROOT/scripts/extract-installer.sh" "$TGZ/extract-installer.sh"
install -m 644 "$ROOT/README.md" "$TGZ/README.md"
tar -C "$WORK" -czf "$OUT/${NAME}-${VERSION}-${ARCH}.tar.gz" "${NAME}-${VERSION}"
cp "$OUT/${NAME}-${VERSION}-${ARCH}.tar.gz" "$OUT/${NAME}-${ARCH}.tar.gz"

echo "artifacts in $OUT:"
ls -l "$OUT"
