# -*- coding: utf-8 -*-
"""
Build standalone Windows x64 single-file executables for PortPier Server and Client.
Each executable bundles its own independent pages/*.html inside the EXE (no external pages/ required),
embeds PE version info, passes full-chain byte-level sanitization gate, and passes live HTTP 200 smoke test.
"""
import hashlib
import json
import marshal
import os
import re
import shutil
import socket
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
    ('本机用户-Administrator', b'administrator'),
    ('本机目录-copaw', b'.copaw'),
    ('私有Python路径', b'appdata\\local\\programs\\python'),
    ('内部产品-FileNest', b'filenest'),
    ('内部产品-AppNetCage', b'appnetcage'),
    ('内部产品-htmlFileAgent', b'htmlfileagent'),
    ('内部产品-LocalReverse', b'localreverse'),
]
FORBIDDEN_REGEX = [
    ('私有路径-Users', rb'c:\\+users\\+(?!runneradmin\b)[a-z0-9._-]+'),
    ('凭据-ghp', rb'ghp_[A-Za-z0-9]{20,}'),
    ('凭据-github_pat', rb'github_pat_[A-Za-z0-9_]{20,}'),
    ('私钥头', rb'-----BEGIN [A-Z ]*PRIVATE KEY-----'),
]
FORBIDDEN_ZH = [
    ('称呼-杨总', '杨总'),
    ('称呼-老板', '老板'),
    ('称呼-甲方', '甲方'),
]


def assert_exe_sanitized(exe_path: str, expected_pages: list):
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
        assert set(expected_pages).issubset(embedded_pages), f'{os.path.basename(exe_path)} missing embedded pages: {embedded_pages}'
        pyz_name = 'PYZ-00.pyz' if 'PYZ-00.pyz' in ar.toc else [n for n in ar.toc if 'PYZ' in n][0]
        pyz_p = os.path.join(tmp, 'pyz.bin')
        open(pyz_p, 'wb').write(ar.extract(pyz_name))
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
    print(f'  sanitization gate ({os.path.basename(exe_path)}): 0 leaks, embedded pages={sorted(embedded_pages)} OK')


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


def build_target(name: str, src_dir: str, main_py: str, ver_txt: str, expected_pages: list, smoke_port: int):
    print(f'\n=== Building Windows x64 {name}.exe ===')
    work_dir = tempfile.mkdtemp(prefix=f'pp_build_{name}_')
    try:
        cmd = [
            sys.executable, '-m', 'PyInstaller',
            '--onefile', '--noconsole', '--noconfirm',
            '--name', name,
            '--distpath', DIST_WIN,
            '--workpath', os.path.join(work_dir, 'work'),
            '--specpath', os.path.join(work_dir, 'spec'),
            '--version-file', os.path.join(src_dir, ver_txt),
            '--add-data', os.path.join(src_dir, 'pages') + ';pages',
            '--paths', src_dir,
            '--hidden-import', 'common',
            main_py,
        ]
        subprocess.run(cmd, cwd=src_dir, check=True)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    exe_path = os.path.join(DIST_WIN, name + '.exe')
    assert os.path.isfile(exe_path), f'missing {exe_path}'
    sz = os.path.getsize(exe_path)
    sha = hashlib.sha256(open(exe_path, 'rb').read()).hexdigest()
    print(f'  built: {exe_path} ({sz:,} B, sha256={sha})')
    assert_exe_sanitized(exe_path, expected_pages)
    smoke_test_exe(exe_path, smoke_port, name)
    return exe_path, sz, sha


def main():
    os.makedirs(DIST_WIN, exist_ok=True)
    results = []
    results.append(build_target(
        'portpier_server',
        os.path.join(ROOT, 'server'),
        os.path.join(ROOT, 'server', 'main.py'),
        'version_info.txt',
        ['login.html', 'admin.html', 'denied.html'],
        19092,
    ))
    results.append(build_target(
        'portpier_client',
        os.path.join(ROOT, 'client'),
        os.path.join(ROOT, 'client', 'main.py'),
        'version_info.txt',
        ['login.html', 'client.html', 'denied.html'],
        19093,
    ))
    print('\nWINDOWS X64 BUILD COMPLETE:')
    for p, sz, sha in results:
        print(f'  {p} | {sz:,} B | {sha}')


if __name__ == '__main__':
    main()
