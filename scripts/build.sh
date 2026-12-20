#!/usr/bin/env bash
# Build aws-quick-linux on x86_64 Linux (Debian/Ubuntu instructions below;
# adapt package names for Fedora/Arch).
set -euo pipefail
cd "$(dirname "$0")/.."

if command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y build-essential rustc cargo pkg-config \
    libgtk-4-dev libwebkitgtk-6.0-dev libsoup-3.0-dev \
    libjavascriptcoregtk-6.0-dev
elif command -v dnf >/dev/null; then
  sudo dnf install -y rust cargo pkgconf-pkg-config gtk4-devel webkitgtk6.0-devel libsoup3-devel
elif command -v pacman >/dev/null; then
  sudo pacman -S --needed rustup base-devel gtk4 webkit2gtk-6.0 libsoup3
else
  echo "error: unknown distro; install Rust + GTK4 + WebKitGTK 6.0 (webkitgtk-6.0) dev packages" >&2
  exit 1
fi

echo "==> cargo build --release --features gui"
cargo build --release --features gui -p aws-quick-linux
echo "==> built: target/release/aws-quick-linux"
echo "    install: sudo install -m755 target/release/aws-quick-linux /usr/local/bin/"
echo "    then: ./scripts/extract-installer.sh && aws-quick-linux check && aws-quick-linux"
