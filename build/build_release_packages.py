# -*- coding: utf-8 -*-
"""
Build standalone cross-platform release packages for PortPier Server and Client:
- Windows x64: formal installers (portpier_server_setup.exe & portpier_client_setup.exe)
               plus standalone main EXEs (portpier_server.exe & portpier_client.exe) with system tray & pages bundled
- Linux x64:   independent portpier-server-linux-x64.tar.gz (28763) & portpier-client-linux-x64.tar.gz (28764) (install.sh + systemd)
- macOS:       independent portpier-server-macos.tar.gz (28763) & portpier-client-macos.tar.gz (28764) (install.sh + launchd)
Every single output package passes a full-chain byte-level sanitization scan.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, 'dist')

EXCLUDE_NAMES = {
    '__pycache__', '.DS_Store', 'Thumbs.db',
    'config.json', 'allowed_clients.json', 'client_auth.json',
    'client_config.json', 'client_rules.json', 'lang_config.json',
    'server.db', 'server.db-wal', 'server.db-shm', 'client_admin.db', 'client_admin.db-wal', 'client_admin.db-shm',
    'logs', 'certs', 'dist', 'legacy', 'build', 'build.bat',
}

FORBIDDEN_TEXT = [
    ('Private Python path', r'AppData\\+Local\\+Programs\\+Python'),
    ('GitHub token', r'ghp_[A-Za-z0-9]{20,}'),
    ('GitHub PAT', r'github_pat_[A-Za-z0-9_]{20,}'),
    ('Private key header', r'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
]

# Optional external extra forbidden terms injected via environment variable (keeps public source clean)
_extra_env = os.environ.get('PORTPIER_EXTRA_FORBIDDEN', '').strip()
if _extra_env:
    try:
        for idx, term in enumerate(json.loads(_extra_env)):
            if term:
                FORBIDDEN_TEXT.append((f'Extra-{idx}', re.escape(str(term))))
    except Exception:
        for idx, ln in enumerate(_extra_env.splitlines()):
            term = ln.strip()
            if term:
                FORBIDDEN_TEXT.append((f'Extra-{idx}', re.escape(term)))


def _copy_clean_dir(src_dir: str, dst_dir: str):
    os.makedirs(dst_dir, exist_ok=True)
    for name in sorted(os.listdir(src_dir)):
        if name in EXCLUDE_NAMES or name.endswith(('.pyc', '.pyo', '.log', '.db', '.db-wal', '.db-shm')):
            continue
        sp = os.path.join(src_dir, name)
        dp = os.path.join(dst_dir, name)
        if os.path.isdir(sp):
            _copy_clean_dir(sp, dp)
        else:
            shutil.copy2(sp, dp)


def _make_install_sh(target: str, os_kind: str) -> str:
    if os_kind == 'linux':
        svc = 'portpier-server.service' if target == 'server' else 'portpier-client.service'
        port_hint = '28763' if target == 'server' else '28764'
        return f"""#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
echo "[PortPier {target.capitalize()}] Installing Python dependencies..."
python3 -m pip install --user -r "$DIR/requirements.txt"
echo "[PortPier {target.capitalize()}] Installing systemd service (requires sudo)..."
SERVICE_SRC="$DIR/{svc}"
SERVICE_DST="/etc/systemd/system/{svc}"
sed "s|/opt/portpier/{target}|$DIR|g" "$SERVICE_SRC" | sudo tee "$SERVICE_DST" >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now "{svc}"
echo "[PortPier {target.capitalize()}] Installed and started via systemd ({svc}, default console port {port_hint})."
"""
    svc_label = 'com.portpier.server' if target == 'server' else 'com.portpier.client'
    port_hint = '28763' if target == 'server' else '28764'
    args_extra = '' if target == 'server' else ' --auto-connect'
    return f"""#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
PLIST="$HOME/Library/LaunchAgents/{svc_label}.plist"
echo "[PortPier {target.capitalize()}] Installing Python dependencies..."
python3 -m pip install --user -r "$DIR/requirements.txt"
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{svc_label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/env</string>
    <string>python3</string>
    <string>$DIR/main.py</string>
    <string>--no-open</string>{('<' + 'string' + '>--auto-connect</' + 'string>') if args_extra else ''}
  </array>
  <key>WorkingDirectory</key><string>$DIR</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF
launchctl unload "$PLIST" >/dev/null 2>&1 || true
launchctl load "$PLIST"
echo "[PortPier {target.capitalize()}] Installed and loaded via launchd ($PLIST, default console port {port_hint})."
"""


def _build_unix_tar(target: str, os_kind: str, out_dir: str):
    folder = f'portpier-{target}'
    out_name = f'portpier-{target}-{os_kind}-x64.tar.gz' if os_kind == 'linux' else f'portpier-{target}-{os_kind}.tar.gz'
    out_path = os.path.join(out_dir, out_name)
    os.makedirs(out_dir, exist_ok=True)
    if os.path.exists(out_path):
        os.remove(out_path)

    src_dir = os.path.join(ROOT, target)
    tmp = tempfile.mkdtemp(prefix=f'pp_pkg_{target}_{os_kind}_')
    try:
        stage = os.path.join(tmp, folder)
        _copy_clean_dir(src_dir, stage)
        shutil.copy2(os.path.join(ROOT, 'LICENSE'), os.path.join(stage, 'LICENSE'))
        shutil.copy2(os.path.join(ROOT, 'THIRD_PARTY_NOTICES.md'), os.path.join(stage, 'THIRD_PARTY_NOTICES.md'))
        install_sh = os.path.join(stage, 'install.sh')
        with open(install_sh, 'w', encoding='utf-8', newline='\n') as f:
            f.write(_make_install_sh(target, os_kind))
        os.chmod(install_sh, 0o755)

        with tarfile.open(out_path, 'w:gz') as tf:
            tf.add(stage, arcname=folder)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    sz = os.path.getsize(out_path)
    sha = hashlib.sha256(open(out_path, 'rb').read()).hexdigest()
    print(f'  built: {out_path} ({sz:,} B, sha256={sha})')
    _assert_tar_sanitized(out_path)
    return out_path, sz, sha


def _assert_tar_sanitized(tar_path: str):
    hits = []
    with tarfile.open(tar_path, 'r:gz') as tf:
        names = tf.getnames()
        assert not any('__pycache__' in n or n.endswith('.db') or n.endswith('.pyc') for n in names), names
        assert any('/pages/' in n and n.endswith('.html') for n in names), f'missing pages/*.html in {tar_path}'
        for m in tf.getmembers():
            if not m.isfile():
                continue
            raw = tf.extractfile(m).read()
            txt = raw.decode('utf-8', errors='ignore')
            txt_clean = txt.replace('Administrator rights', 'AdminPriv rights').replace('administrator privileges', 'adminpriv privileges')
            for pn, pat in FORBIDDEN_TEXT:
                for mm in re.finditer(pat, txt_clean, re.I):
                    hits.append((m.name, pn, mm.group(0)))
    assert not hits, f'Sanitization failed for {tar_path}: {hits}'
    print(f'  sanitization gate ({os.path.basename(tar_path)}): 0 leaks, files={len(names)} OK')


def main():
    print('=== 1/3 Building Windows x64 formal installers & main EXEs ===')
    subprocess.run([sys.executable, os.path.join(ROOT, 'build', 'build_win.py')], check=True)

    print('\n=== 2/3 Building Linux standalone Server & Client .tar.gz ===')
    dist_linux = os.path.join(DIST, 'linux')
    res = []
    res.append(_build_unix_tar('server', 'linux', dist_linux))
    res.append(_build_unix_tar('client', 'linux', dist_linux))

    print('\n=== 3/3 Building macOS standalone Server & Client .tar.gz ===')
    dist_macos = os.path.join(DIST, 'macos')
    res.append(_build_unix_tar('server', 'macos', dist_macos))
    res.append(_build_unix_tar('client', 'macos', dist_macos))

    print('\n=== ALL RELEASE ARTIFACTS ===')
    for sub in ('windows', 'linux', 'macos'):
        d = os.path.join(DIST, sub)
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            sz = os.path.getsize(p)
            sha = hashlib.sha256(open(p, 'rb').read()).hexdigest()
            print(f'  [{sub:7s}] {fn:36s} {sz:>10,} B  sha256={sha}')


if __name__ == '__main__':
    main()
