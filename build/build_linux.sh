#!/usr/bin/env bash
# Build standalone native Linux binaries for PortPier Server and Client.
# Run on a Linux x86_64 or arm64 host with Python 3.10+ installed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$(uname -m)"
OUT="$ROOT/dist/linux"
mkdir -p "$OUT"

python3 -m pip install --user pyinstaller flask waitress cryptography >/dev/null

build_one() {
  local name="$1"
  local dir="$2"
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  echo "=== Building native Linux ${name} (${ARCH}) ==="
  (cd "$dir" && python3 -m PyInstaller --onefile --noconfirm \
    --name "$name" \
    --distpath "$tmp/dist" \
    --workpath "$tmp/work" \
    --specpath "$tmp/spec" \
    --add-data "$dir/pages:pages" \
    --paths "$dir" \
    --hidden-import common \
    main.py)
  cp "$tmp/dist/$name" "$OUT/${name}-linux-${ARCH}"
  chmod +x "$OUT/${name}-linux-${ARCH}"
  sha256sum "$OUT/${name}-linux-${ARCH}"
}

build_one "portpier_server" "$ROOT/server"
build_one "portpier_client" "$ROOT/client"
echo "Native Linux binaries ready in $OUT"
