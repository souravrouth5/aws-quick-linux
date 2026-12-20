#!/usr/bin/env bash
# Extract the official AWS Quick renderer + helper from Amazon's Windows
# installer into ~/.local/share/aws-quick-linux/ (renderer/, preload.js,
# agent/). Nothing is redistributed by this repo; extraction happens on
# your machine for your own use under your Quick account.
#
# Requires: curl, 7z (p7zip/7zip), python3. Optional: wine (to run the
# Windows helper on Linux — see README).
set -euo pipefail

INSTALLER_URL="https://desktop.downloads.quick.aws.com/windows/x64/Amazon-Quick.exe"
DEST="${AWS_QUICK_LINUX_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/aws-quick-linux}"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/aws-quick-linux"
mkdir -p "$DEST" "$CACHE"

for cmd in curl 7z python3 sha256sum; do
  command -v "$cmd" >/dev/null || { echo "error: $cmd not found" >&2; exit 1; }
done

INSTALLER="$CACHE/Amazon-Quick.exe"
if [[ ! -f "$INSTALLER" ]]; then
  echo "==> Downloading official installer (~510 MB)"
  curl -fL --retry 3 -o "$INSTALLER.part" "$INSTALLER_URL"
  mv "$INSTALLER.part" "$INSTALLER"
fi
echo "==> Installer SHA-256: $(sha256sum "$INSTALLER" | cut -d' ' -f1)"

WORK="$(mktemp -d "$CACHE/extract.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "==> Unpacking NSIS installer"
7z e -y -o"$WORK" "$INSTALLER" '$PLUGINSDIR/app-64.7z' >/dev/null
mkdir -p "$WORK/win"
7z x -y -o"$WORK/win" "$WORK/app-64.7z" 'resources/app.asar' 'resources/agent.zip' >/dev/null

echo "==> Extracting renderer + preload from app.asar"
python3 - "$WORK/win/resources/app.asar" "$DEST" <<'PY'
import struct, json, os, sys
src, dest = sys.argv[1], sys.argv[2]
with open(src, 'rb') as f:
    _, _, _, header_len = struct.unpack('<IIII', f.read(16))
    # header pickle: 4-byte size + string; read the JSON string
    f.seek(8)
    _, str_size = struct.unpack('<II', f.read(8))
    header = f.read(str_size).decode('utf-8')
    tree = json.loads(header)
    base = 16 + str_size
    if base % 4: base += 4 - (base % 4)
    def walk(node, prefix=''):
        for name, v in node.get('files', {}).items():
            path = f"{prefix}/{name}" if prefix else name
            if 'files' in v: yield from walk(v, path)
            else: yield path, v
    pkg = None
    for path, v in walk(tree):
        if v.get('unpacked'): continue
        if path == 'package.json':
            f.seek(base + int(v['offset'])); pkg = json.loads(f.read(int(v['size'])))
        if path.startswith('dist/renderer/'):
            f.seek(base + int(v['offset'])); data = f.read(int(v['size']))
            out = os.path.join(dest, 'renderer', path[len('dist/renderer/'):])
            os.makedirs(os.path.dirname(out), exist_ok=True)
            open(out, 'wb').write(data)
        elif path == 'dist/main/preload.js':
            f.seek(base + int(v['offset'])); data = f.read(int(v['size']))
            open(os.path.join(dest, 'preload.js'), 'wb').write(data)
    print(f"==> quickwork {pkg['version'] if pkg else '?'}")
PY

echo "==> Extracting helper (agent.zip, PyInstaller one-dir: quickwork-agent.exe + _internal/)"
# agent.zip stores Windows backslash paths. 7z on Linux would create files with
# literal '\' in their names, so extract with python3 and normalize to '/'.
python3 - "$WORK/win/resources/agent.zip" "$DEST/agent" <<'PY'
import os, shutil, sys, zipfile
src, dest = sys.argv[1], sys.argv[2]
os.makedirs(dest, exist_ok=True)
n = 0
with zipfile.ZipFile(src) as z:
    for info in z.infolist():
        name = info.filename.replace("\\", "/").lstrip("/")
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if not parts or any(p == ".." or ":" in p for p in parts):
            continue
        out = os.path.join(dest, *parts)
        if info.is_dir() or name.endswith("/"):
            os.makedirs(out, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with z.open(info) as fi, open(out, "wb") as fo:
            shutil.copyfileobj(fi, fo, 1024 * 1024)
        n += 1
print(f"==> helper files extracted: {n}")
PY

# Wine 9.0's builtin ucrtbase.dll lacks crealf (the helper's Python deps call
# it). Copy the bundle's real Microsoft ucrtbase.dll next to the exe so the
# per-process WINEDLLOVERRIDES=ucrtbase=n set by quick-core can load it.
if [[ -f "$DEST/agent/_internal/ucrtbase.dll" ]]; then
  cp -f "$DEST/agent/_internal/ucrtbase.dll" "$DEST/agent/ucrtbase.dll"
fi

echo "==> Done:"
echo "    renderer : $DEST/renderer/index.html"
echo "    preload  : $DEST/preload.js"
echo "    helper   : $DEST/agent/quickwork-agent.exe ($DEST/agent/_internal/)"
echo "    (run the helper under Wine: sudo apt install --no-install-recommends wine64, or set AWS_QUICK_HELPER_CMD)"
