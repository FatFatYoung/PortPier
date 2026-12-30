#!/usr/bin/env bash
# Build standalone native macOS binaries for PortPier Server and Client.
# Run on a macOS arm64 (Apple Silicon) or x86_64 host with Python 3.10+ installed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$(uname -m)"
OUT="$ROOT/dist/macos"
mkdir -p "$OUT"

python3 -m pip install --user pyinstaller flask waitress cryptography >/dev/null

build_one() {
  local name="$1"
  local dir="$2"
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  echo "=== Building native macOS ${name} (${ARCH}) ==="
  (cd "$dir" && python3 -m PyInstaller --onefile --noconfirm \
    --name "$name" \
    --distpath "$tmp/dist" \
    --workpath "$tmp/work" \
    --specpath "$tmp/spec" \
    --add-data "$dir/pages:pages" \
    --paths "$dir" \
    --hidden-import common \
    main.py)
  cp "$tmp/dist/$name" "$OUT/${name}-macos-${ARCH}"
  chmod +x "$OUT/${name}-macos-${ARCH}"
  shasum -a 256 "$OUT/${name}-macos-${ARCH}"
}

build_one "portpier_server" "$ROOT/server"
build_one "portpier_client" "$ROOT/client"
echo "Native macOS binaries ready in $OUT"
