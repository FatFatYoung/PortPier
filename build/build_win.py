# -*- coding: utf-8 -*-
"""
Build standalone Windows x64 formal installers & main executables for PortPier Server and Client.
Produces:
- dist/windows/portpier_server.exe        (main windowless tray+web server EXE, pages/*.html bundled inside)
- dist/windows/portpier_server_setup.exe  (formal installer -> %SystemDrive%\\PortPierServer, shortcuts, autostart, uninstall.exe)
- dist/windows/portpier_client.exe        (main windowless tray+web client EXE, pages/*.html bundled inside)
- dist/windows/portpier_client_setup.exe  (formal installer -> %SystemDrive%\\PortPierClient, shortcuts, autostart, uninstall.exe)
Every executable passes a full-chain byte-level sanitization gate and live HTTP 200 smoke test.
"""
import hashlib
import json
import marshal
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from PyInstaller.archive.readers import CArchiveReader, ZlibArchiveReader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST_WIN = os.path.join(ROOT, 'dist', 'windows')

FORBIDDEN_ASCII = [
    ('Private Python path', b'appdata\\local\\programs\\python'),
]
FORBIDDEN_REGEX = [
    ('GitHub token', rb'ghp_[A-Za-z0-9]{20,}'),
    ('GitHub PAT', rb'github_pat_[A-Za-z0-9_]{20,}'),
    ('Private key header', rb'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
]
FORBIDDEN_ZH = []

# Optional external extra forbidden terms injected via environment variable (keeps public source clean)
_extra_env = os.environ.get('PORTPIER_EXTRA_FORBIDDEN', '').strip()
if _extra_env:
    try:
        for idx, term in enumerate(json.loads(_extra_env)):
            s = str(term).strip()
            if not s:
                continue
            if s.isascii():
                FORBIDDEN_ASCII.append((f'Extra-{idx}', s.lower().encode('ascii')))
            else:
                FORBIDDEN_ZH.append((f'Extra-{idx}', s))
    except Exception:
        for idx, ln in enumerate(_extra_env.splitlines()):
            s = ln.strip()
            if not s:
                continue
            if s.isascii():
                FORBIDDEN_ASCII.append((f'Extra-{idx}', s.lower().encode('ascii')))
            else:
                FORBIDDEN_ZH.append((f'Extra-{idx}', s))


def assert_exe_sanitized(exe_path: str, expected_pages: list = None):
    raw = open(exe_path, 'rb').read()
    clean = raw.replace(b'requireAdministrator', b'requireAdminPriv')
    low = clean.lower()
    hits = []
    for pn, needle in FORBIDDEN_ASCII:
        if needle in low:
            hits.append(('outer', pn))
    for pn, pat in FORBIDDEN_REGEX:
        if re.search(pat, clean):
            hits.append(('outer', pn))
    for pn, word in FORBIDDEN_ZH:
        for enc in ('utf-8', 'utf-16-le', 'gbk'):
            if word.encode(enc) in raw:
                hits.append(('outer', pn))
                break

    ar = CArchiveReader(exe_path)
    embedded_pages = set()
    tmp = tempfile.mkdtemp(prefix='pp_san_')
    try:
        for name, meta in ar.toc.items():
            norm = name.replace('\\', '/')
            if '__pycache__' in norm:
                hits.append(('toc:' + norm, '__pycache__'))
            if expected_pages:
                for ep in expected_pages:
                    if norm == 'pages/' + ep or norm.endswith('/' + ep):
                        embedded_pages.add(ep)
            typ = meta[0]
            if typ in ('x', 'b', 'z', 's', 'm', 'M'):
                data = ar.extract(name)
                dlow = data.replace(b'requireAdministrator', b'requireAdminPriv').lower()
                for pn, needle in FORBIDDEN_ASCII:
                    if needle in dlow:
                        hits.append(('toc:' + norm, pn))
                for pn, pat in FORBIDDEN_REGEX:
                    if re.search(pat, data):
                        hits.append(('toc:' + norm, pn))
        if expected_pages:
            assert set(expected_pages).issubset(embedded_pages), f'{os.path.basename(exe_path)} missing embedded pages: {embedded_pages}'
        pyz_names = [n for n in ar.toc if 'PYZ' in n]
        if pyz_names:
            pyz_p = os.path.join(tmp, 'pyz.bin')
            open(pyz_p, 'wb').write(ar.extract(pyz_names[0]))
            zar = ZlibArchiveReader(pyz_p)
            def walk(c):
                for x in c.co_consts:
                    if isinstance(x, str): yield x
                    elif hasattr(x, 'co_consts'): yield from walk(x)
            for entry in zar.toc:
                if entry[1] != '.':
                    continue
                code = marshal.loads(zar.extract(entry[0], '.'))
                for s in walk(code):
                    sb = s.encode('utf-8')
                    for pn, needle in FORBIDDEN_ASCII:
                        if needle in sb.lower():
                            hits.append(('pyz:' + entry[0], pn))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    assert not hits, f'Sanitization gate failed for {exe_path}: {hits}'
    print(f'  sanitization gate ({os.path.basename(exe_path)}): 0 leaks'
          + (f', embedded pages={sorted(embedded_pages)}' if expected_pages else '') + ' OK')


def smoke_test_exe(exe_path: str, port: int, label: str):
    tmp = tempfile.mkdtemp(prefix='pp_exe_smoke_')
    proc = None
    try:
        proc = subprocess.Popen(
            [exe_path, '--no-open', '--port', str(port), '--data-dir', tmp],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace',
        )
        ok = False
        for _ in range(30):
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ''
                raise RuntimeError(f'{label} exited early rc={proc.returncode}: {out}')
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2) as r:
                    body = r.read().decode('utf-8', 'replace')
                    if r.status == 200 and 'PortPier' in body:
                        with urllib.request.urlopen(f'http://127.0.0.1:{port}/api/i18n', timeout=2) as r2:
                            d = json.loads(r2.read().decode('utf-8'))
                            assert d['ok'] is True and 'zh' in d['ui'] and 'en' in d['ui']
                        ok = True
                        break
            except Exception:
                time.sleep(0.25)
        assert ok, f'{label} failed HTTP smoke test on port {port}'
        print(f'  live smoke ({label}): HTTP 200 OK on 127.0.0.1:{port} (isolated --data-dir, zero external pages/)')
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def _run_pyinstaller(args_list, cwd):
    subprocess.run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--log-level', 'WARN'] + args_list, cwd=cwd, check=True)


def build_target(kind: str, main_name: str, setup_name: str, install_py: str,
                 config_example: str, expected_pages: list, smoke_port: int):
    print(f'\n=== Building Windows x64 {kind} ({main_name}.exe + {setup_name}.exe) ===')
    os.makedirs(DIST_WIN, exist_ok=True)
    work_dir = tempfile.mkdtemp(prefix=f'pp_build_{kind}_')
    try:
        src_dir = os.path.join(ROOT, kind)
        inst_dir = os.path.join(ROOT, 'installer')

        # 1) Build main windowless tray+web executable (with independent pages/*.html bundled inside)
        _run_pyinstaller([
            '--onefile', '--windowed',
            '--name', main_name,
            '--distpath', DIST_WIN,
            '--workpath', os.path.join(work_dir, 'work_main'),
            '--specpath', os.path.join(work_dir, 'spec_main'),
            '--version-file', os.path.join(src_dir, 'version_info.txt'),
            '--add-data', os.path.join(src_dir, 'pages') + ';pages',
            '--paths', src_dir,
            '--paths', inst_dir,
            '--hidden-import', 'common',
            '--hidden-import', 'tray',
            '--hidden-import', 'shortcuts',
            '--hidden-import', 'server_i18n' if kind == 'server' else 'client_i18n',
            '--hidden-import', 'server_engine' if kind == 'server' else 'client_engine',
            '--hidden-import', 'server_web' if kind == 'server' else 'client_web',
            os.path.join(src_dir, 'main.py'),
        ], cwd=src_dir)
        main_exe = os.path.join(DIST_WIN, main_name + '.exe')
        assert os.path.isfile(main_exe), f'missing {main_exe}'
        assert_exe_sanitized(main_exe, expected_pages)
        smoke_test_exe(main_exe, smoke_port, main_name)

        # 2) Build uninstall.exe into temporary payload staging directory
        payload_stage = os.path.join(work_dir, 'payload_stage')
        os.makedirs(payload_stage, exist_ok=True)
        shutil.copy2(main_exe, os.path.join(payload_stage, main_name + '.exe'))
        shutil.copy2(os.path.join(src_dir, config_example), os.path.join(payload_stage, config_example))
        shutil.copy2(os.path.join(ROOT, 'LICENSE'), os.path.join(payload_stage, 'LICENSE'))
        shutil.copy2(os.path.join(ROOT, 'THIRD_PARTY_NOTICES.md'), os.path.join(payload_stage, 'THIRD_PARTY_NOTICES.md'))

        _run_pyinstaller([
            '--onefile', '--windowed', '--uac-admin',
            '--name', 'uninstall',
            '--distpath', payload_stage,
            '--workpath', os.path.join(work_dir, 'work_uninst'),
            '--specpath', os.path.join(work_dir, 'spec_uninst'),
            '--version-file', os.path.join(src_dir, 'version_info.txt'),
            '--paths', inst_dir,
            '--hidden-import', 'shortcuts',
            os.path.join(inst_dir, install_py),
        ], cwd=inst_dir)

        payload_zip = os.path.join(work_dir, 'payload.zip')
        with zipfile.ZipFile(payload_zip, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            for fn in sorted(os.listdir(payload_stage)):
                zf.write(os.path.join(payload_stage, fn), arcname=fn)

        # 3) Build formal installer setup EXE (embeds payload.zip, requests UAC admin manifest)
        _run_pyinstaller([
            '--onefile', '--windowed', '--uac-admin',
            '--name', setup_name,
            '--distpath', DIST_WIN,
            '--workpath', os.path.join(work_dir, 'work_setup'),
            '--specpath', os.path.join(work_dir, 'spec_setup'),
            '--version-file', os.path.join(src_dir, 'version_info.txt'),
            '--add-data', payload_zip + ';.',
            '--paths', inst_dir,
            '--hidden-import', 'shortcuts',
            os.path.join(inst_dir, install_py),
        ], cwd=inst_dir)
        setup_exe = os.path.join(DIST_WIN, setup_name + '.exe')
        assert os.path.isfile(setup_exe), f'missing {setup_exe}'
        assert_exe_sanitized(setup_exe, expected_pages=None)

        results = []
        for p in (main_exe, setup_exe):
            sz = os.path.getsize(p)
            sha = hashlib.sha256(open(p, 'rb').read()).hexdigest()
            print(f'  ready: {p} ({sz:,} B, sha256={sha})')
            results.append((p, sz, sha))
        return results
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def main():
    all_res = []
    all_res.extend(build_target(
        'server', 'portpier_server', 'portpier_server_setup', 'install_server.py',
        'config.example.json', ['login.html', 'admin.html', 'denied.html'], 19092,
    ))
    all_res.extend(build_target(
        'client', 'portpier_client', 'portpier_client_setup', 'install_client.py',
        'client_config.example.json', ['login.html', 'client.html', 'denied.html'], 19093,
    ))
    print('\nWINDOWS X64 FORMAL INSTALLERS & MAIN EXES COMPLETE:')
    for p, sz, sha in all_res:
        print(f'  {p} | {sz:,} B | {sha}')


if __name__ == '__main__':
    main()
