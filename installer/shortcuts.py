# -*- coding: utf-8 -*-
"""
Fast, native, zero-hang Windows shortcut (.lnk) creation and thorough removal helper for PortPier.

- Creation: creates EXACTLY ONE canonical Desktop shortcut + ONE canonical Start Menu shortcut,
  after clearing any stale duplicates for the same product, and saves shortcuts_manifest.json.
- Removal: zero PowerShell dependency!
  1) Deletes exact paths recorded in shortcuts_manifest.json.
  2) Collects EVERY Desktop & Start Menu path from Windows Registry (HKCU + HKEY_USERS\\* Shell Folders),
     Win32 SHGetFolderPathW, environment variables (USERPROFILE/OneDrive/APPDATA/PUBLIC/ProgramData),
     interactive user profile, and C:\\Users\\* sweep.
  3) Parses MS-SHLLINK binary format in pure Python (1 ms, zero subprocess) to detect ANY .lnk whose
     target/working directory points to the install folder, even if renamed or marked read-only!
  4) Verifies zero remaining shortcuts and flushes Explorer icon cache via SHChangeNotify.
"""
import ctypes
import json
import os
import struct
import subprocess
import sys
import time

CREATE_NO_WINDOW = 0x08000000

CSIDL_DESKTOP = 0x0000
CSIDL_PROGRAMS = 0x0002
CSIDL_DESKTOPDIRECTORY = 0x0010
CSIDL_COMMON_DESKTOPDIRECTORY = 0x0019
CSIDL_COMMON_PROGRAMS = 0x0017

SHCNE_ASSOCCHANGED = 0x08000000
SHCNF_FLUSH = 0x1000
FILE_ATTRIBUTE_NORMAL = 0x80
MOVEFILE_DELAY_UNTIL_REBOOT = 0x4

HKEY_CURRENT_USER = 0x80000001
HKEY_USERS = 0x80000003
KEY_READ = 0x20019


def _init_win32():
    if sys.platform != 'win32':
        return
    try:
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        s32 = ctypes.windll.shell32
        k32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        k32.SetFileAttributesW.restype = wintypes.BOOL
        k32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        k32.MoveFileExW.restype = wintypes.BOOL
        s32.SHGetFolderPathW.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR]
        s32.SHGetFolderPathW.restype = ctypes.c_long
        s32.SHChangeNotify.argtypes = [wintypes.LONG, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p]
        s32.SHChangeNotify.restype = None
    except Exception:
        pass


_init_win32()


def _sh_get_folder_path(csidl: int) -> str:
    if sys.platform != 'win32':
        return ''
    try:
        buf = ctypes.create_unicode_buffer(260)
        hr = ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
        if hr == 0 and buf.value:
            return os.path.abspath(os.path.expandvars(buf.value))
    except Exception:
        pass
    return ''


def _reg_query_string(root_key, subkey: str, value_name: str) -> str:
    if sys.platform != 'win32':
        return ''
    try:
        import winreg
        with winreg.OpenKey(root_key, subkey, 0, KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            if isinstance(val, str) and val.strip():
                return os.path.expandvars(val.strip())
    except OSError:
        pass
    return ''


def _reg_collect_all_users_folders() -> tuple:
    """Read Desktop & Programs folders and user profile paths directly from Windows Registry (fast, pure Win32)."""
    if sys.platform != 'win32':
        return ([], [])
    folder_cands = []
    profile_cands = []
    subkeys = (
        r'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders',
        r'Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
    )

    # 1) Current user (HKCU)
    for sk in subkeys:
        for vn in ('Desktop', 'Programs', 'Common Desktop', 'Common Programs'):
            v = _reg_query_string(HKEY_CURRENT_USER, sk, vn)
            if v:
                folder_cands.append(v)

    # 2) Every loaded user hive under HKEY_USERS
    try:
        import winreg
        with winreg.OpenKey(HKEY_USERS, '', 0, KEY_READ) as hku:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(hku, i)
                    i += 1
                except OSError:
                    break
                if not sid or sid.endswith('_Classes'):
                    continue
                # Volatile Environment -> USERPROFILE (instant, no WMI!)
                vp = _reg_query_string(HKEY_USERS, sid + r'\Volatile Environment', 'USERPROFILE')
                if vp:
                    profile_cands.append(vp)
                for sk in subkeys:
                    full_sk = sid + '\\' + sk
                    for vn in ('Desktop', 'Programs'):
                        v = _reg_query_string(HKEY_USERS, full_sk, vn)
                        if v:
                            folder_cands.append(v)
    except Exception:
        pass

    return (folder_cands, profile_cands)


def _parse_lnk_info(lnk_path: str) -> tuple:
    """Pure-Python MS-SHLLINK parser returning (target_paths_list, working_dir) in <1 ms."""
    targets = []
    workdir = ''
    try:
        raw = open(lnk_path, 'rb').read(32768)
        if len(raw) < 76 or raw[:4] != b'\x4c\x00\x00\x00':
            return ([], '')
        flags = struct.unpack_from('<I', raw, 20)[0]
        off = 76
        # 1) Skip LinkTargetIDList if present (HasLinkTargetIDList = bit 0)
        if flags & 0x01:
            if off + 2 > len(raw):
                return ([], '')
            idlist_sz = struct.unpack_from('<H', raw, off)[0]
            off += 2 + idlist_sz
        # 2) Parse LinkInfo if present (HasLinkInfo = bit 1)
        if (flags & 0x02) and off + 28 <= len(raw):
            li_start = off
            li_sz, li_hdr_sz, li_flags, _vol, local_base_off = struct.unpack_from('<IIIII', raw, off)
            if 0 < li_sz <= len(raw) - li_start:
                li_end = li_start + li_sz
                # LocalBasePath (ANSI / GBK)
                if local_base_off > 0 and li_start + local_base_off < li_end:
                    p = raw[li_start + local_base_off:li_end].split(b'\x00', 1)[0]
                    if p:
                        targets.append(p.decode('gbk', 'replace'))
                        targets.append(p.decode('ascii', 'ignore'))
                # LocalBasePathOffsetUnicode (offset 28 in LinkInfo header when hdr_sz >= 0x24 and bit 0 set)
                if li_hdr_sz >= 0x24 and (li_flags & 0x01) and off + 32 <= len(raw):
                    ubase_off = struct.unpack_from('<I', raw, off + 28)[0]
                    if ubase_off > 0 and li_start + ubase_off < li_end:
                        up = raw[li_start + ubase_off:li_end].split(b'\x00\x00', 1)[0]
                        if up:
                            try:
                                targets.append(up.decode('utf-16le', 'ignore'))
                            except Exception:
                                pass
            off = li_start + li_sz
        # 3) Parse StringData (NAME / RELATIVE_PATH / WORKING_DIR / CMD_ARGS)
        unicode_str = bool(flags & 0x80)
        for bit_idx in (2, 3, 4, 5):
            if flags & (1 << bit_idx):
                if off + 2 > len(raw):
                    break
                cnt = struct.unpack_from('<H', raw, off)[0]
                off += 2
                if unicode_str:
                    chunk = raw[off:off + cnt * 2]
                    off += cnt * 2
                    try:
                        s = chunk.decode('utf-16le', 'ignore').rstrip('\x00')
                    except Exception:
                        s = ''
                else:
                    chunk = raw[off:off + cnt]
                    off += cnt
                    s = chunk.decode('gbk', 'replace').rstrip('\x00')
                if bit_idx == 3 and s:  # RELATIVE_PATH
                    targets.append(s)
                elif bit_idx == 4 and s:  # WORKING_DIR
                    workdir = s
    except Exception:
        pass
    return ([t for t in targets if t], workdir)


def _user_desktop_candidates(profile_dir: str) -> list:
    dirs = []
    if not profile_dir or not os.path.isdir(profile_dir):
        return dirs
    for sub in ('Desktop', '桌面', r'OneDrive\Desktop', r'OneDrive\桌面'):
        p = os.path.join(profile_dir, sub)
        if os.path.isdir(p):
            dirs.append(os.path.abspath(p))
    od = os.path.join(profile_dir, 'OneDrive')
    if os.path.isdir(od):
        try:
            for entry in os.listdir(od):
                for dname in ('Desktop', '桌面'):
                    cand = os.path.join(od, entry, dname)
                    if os.path.isdir(cand):
                        dirs.append(os.path.abspath(cand))
        except OSError:
            pass
    return dirs


def _dedupe_existing(paths) -> list:
    out, seen = [], set()
    for p in paths:
        if not p or not isinstance(p, str):
            continue
        ap = os.path.abspath(os.path.expandvars(p.strip()))
        key = ap.lower().rstrip('\\/')
        if key not in seen and os.path.isdir(ap):
            seen.add(key)
            out.append(ap)
    return out


def resolve_create_dirs() -> list:
    """Resolve EXACTLY ONE real Desktop directory and ONE real Start Menu Programs directory (fast, zero WMI)."""
    if sys.platform != 'win32':
        return []
    reg_folders, reg_profiles = _reg_collect_all_users_folders()
    up = os.environ.get('USERPROFILE', '')
    appdata = os.environ.get('APPDATA', '')

    reg_desks = [p for p in reg_folders if p.lower().endswith(('\\desktop', '\\桌面'))]
    reg_progs = [p for p in reg_folders if 'start menu\\programs' in p.lower()]

    desk_cands = []
    prog_cands = []

    desk = _sh_get_folder_path(CSIDL_DESKTOPDIRECTORY) or _sh_get_folder_path(CSIDL_DESKTOP)
    if desk and '\\systemprofile\\' not in desk.lower():
        desk_cands.append(desk)
    if up and '\\systemprofile\\' not in up.lower():
        desk_cands.extend(_user_desktop_candidates(up))

    prog = _sh_get_folder_path(CSIDL_PROGRAMS)
    if prog and '\\systemprofile\\' not in prog.lower():
        prog_cands.append(prog)
    if appdata and '\\systemprofile\\' not in appdata.lower():
        prog_cands.append(os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    desk_cands.extend(reg_desks)
    prog_cands.extend(reg_progs)
    for rp in reg_profiles:
        if rp and '\\systemprofile\\' not in rp.lower():
            desk_cands.extend(_user_desktop_candidates(rp))
            prog_cands.append(os.path.join(rp, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    uniq_desks = _dedupe_existing(desk_cands)
    uniq_progs = _dedupe_existing(prog_cands)

    # Prefer current interactive desktop user's folder when elevated under another admin account
    targets = []
    if uniq_desks:
        # If USERPROFILE has a direct Desktop, prefer it unless running as a different admin account
        chosen_desk = uniq_desks[0]
        if up and '\\systemprofile\\' not in up.lower():
            up_desks = _dedupe_existing(_user_desktop_candidates(up))
            if up_desks:
                chosen_desk = up_desks[0]
        targets.append(chosen_desk)
    if uniq_progs:
        chosen_prog = uniq_progs[0]
        if appdata and '\\systemprofile\\' not in appdata.lower():
            ap_prog = os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs')
            if os.path.isdir(ap_prog):
                chosen_prog = os.path.abspath(ap_prog)
        targets.append(chosen_prog)
    return targets


def resolve_all_shortcut_dirs(extra_paths=None) -> list:
    """Collect EVERY plausible Desktop & Start Menu Programs folder across Registry + Win32 + all users."""
    if sys.platform != 'win32':
        return []
    cands = []
    if extra_paths:
        for p in extra_paths:
            if p:
                cands.append(os.path.dirname(p))

    reg_folders, reg_profiles = _reg_collect_all_users_folders()
    cands.extend(reg_folders)

    for csidl in (CSIDL_DESKTOPDIRECTORY, CSIDL_DESKTOP, CSIDL_COMMON_DESKTOPDIRECTORY,
                  CSIDL_PROGRAMS, CSIDL_COMMON_PROGRAMS):
        p = _sh_get_folder_path(csidl)
        if p:
            cands.append(p)

    up = os.environ.get('USERPROFILE', '')
    if up:
        cands.extend(_user_desktop_candidates(up))
        cands.append(os.path.join(up, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
    for ov_key in ('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial'):
        ov = os.environ.get(ov_key, '')
        if ov:
            cands.append(os.path.join(ov, 'Desktop'))
            cands.append(os.path.join(ov, '桌面'))
    appdata = os.environ.get('APPDATA', '')
    if appdata:
        cands.append(os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
    pub = os.environ.get('PUBLIC', r'C:\Users\Public')
    if pub:
        cands.append(os.path.join(pub, 'Desktop'))
        cands.append(os.path.join(pub, '桌面'))
    progdata = os.environ.get('ProgramData', os.environ.get('ALLUSERSPROFILE', r'C:\ProgramData'))
    if progdata:
        cands.append(os.path.join(progdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    for rp in reg_profiles:
        if rp and '\\systemprofile\\' not in rp.lower():
            cands.extend(_user_desktop_candidates(rp))
            cands.append(os.path.join(rp, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    users_root = os.path.splitdrive(os.environ.get('SystemDrive', 'C:') + os.sep)[0] + '\\Users'
    if os.path.isdir(users_root):
        try:
            for name in os.listdir(users_root):
                low = name.lower()
                if low in ('default', 'default user', 'all users', 'defaultapppool'):
                    continue
                udir = os.path.join(users_root, name)
                if not os.path.isdir(udir):
                    continue
                cands.extend(_user_desktop_candidates(udir))
                cands.append(os.path.join(udir, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
        except OSError:
            pass

    return _dedupe_existing(cands)


def refresh_shell_icons():
    if sys.platform != 'win32':
        return
    try:
        ctypes.windll.shell32.SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, None, None)
    except Exception:
        pass


def _ps_escape(s: str) -> str:
    return s.replace("'", "''")


def _create_one_lnk_powershell(lnk_path: str, target_exe: str, work_dir: str) -> bool:
    ps = (
        "$ErrorActionPreference='Stop'; "
        "$ws=New-Object -ComObject WScript.Shell; "
        "$d=Split-Path -Parent '%s'; if(!(Test-Path $d)){ New-Item -ItemType Directory -Force -Path $d|Out-Null }; "
        "$l=$ws.CreateShortcut('%s'); "
        "$l.TargetPath='%s'; $l.WorkingDirectory='%s'; $l.IconLocation='%s,0'; $l.Save()"
    ) % (_ps_escape(lnk_path), _ps_escape(lnk_path), _ps_escape(target_exe), _ps_escape(work_dir), _ps_escape(target_exe))
    try:
        r = subprocess.run(
            ['powershell', '-NoProfile', '-Command', ps],
            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=15,
        )
        return r.returncode == 0 and os.path.isfile(lnk_path)
    except Exception:
        return False


def _create_one_lnk_vbs(lnk_path: str, target_exe: str, work_dir: str) -> bool:
    import tempfile
    vbs_path = ''
    try:
        fd, vbs_path = tempfile.mkstemp(suffix='.vbs')
        os.close(fd)
        with open(vbs_path, 'w', encoding='utf-8') as f:
            f.write(
                'Set ws = CreateObject("WScript.Shell")\n'
                'Set l = ws.CreateShortcut("%s")\n'
                'l.TargetPath = "%s"\n'
                'l.WorkingDirectory = "%s"\n'
                'l.IconLocation = "%s,0"\n'
                'l.Save\n'
            ) % (
                lnk_path.replace('"', '""'),
                target_exe.replace('"', '""'),
                work_dir.replace('"', '""'),
                target_exe.replace('"', '""'),
            )
        r = subprocess.run(
            ['cscript.exe', '//nologo', vbs_path],
            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=15,
        )
        return r.returncode == 0 and os.path.isfile(lnk_path)
    except Exception:
        return False
    finally:
        if vbs_path and os.path.exists(vbs_path):
            try:
                os.remove(vbs_path)
            except OSError:
                pass


def _save_manifest(dst_dir: str, paths: list):
    if not dst_dir or not os.path.isdir(dst_dir):
        return
    mp = os.path.join(dst_dir, 'shortcuts_manifest.json')
    try:
        with open(mp, 'w', encoding='utf-8') as f:
            json.dump({'created': paths}, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def _load_manifest(dst_dir: str) -> list:
    if not dst_dir:
        return []
    mp = os.path.join(dst_dir, 'shortcuts_manifest.json')
    if not os.path.isfile(mp):
        return []
    try:
        data = json.load(open(mp, 'r', encoding='utf-8'))
        if isinstance(data, dict) and isinstance(data.get('created'), list):
            return [str(x) for x in data['created'] if x]
        if isinstance(data, list):
            return [str(x) for x in data if x]
    except Exception:
        pass
    return []


def create_shortcuts(lnk_name: str, target_exe: str, work_dir: str) -> list:
    """Create ONE canonical Desktop shortcut and ONE canonical Start Menu shortcut."""
    if sys.platform != 'win32':
        return []
    if isinstance(lnk_name, (list, tuple)):
        lnk_name = lnk_name[0]
    dirs = resolve_create_dirs()
    created = []
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        lnk_path = os.path.join(d, lnk_name)
        if _create_one_lnk_powershell(lnk_path, target_exe, work_dir) or _create_one_lnk_vbs(lnk_path, target_exe, work_dir):
            created.append(lnk_path)
    _save_manifest(work_dir, created)
    refresh_shell_icons()
    return created


def _force_remove_file(path: str) -> bool:
    if not os.path.exists(path):
        return True
    try:
        ctypes.windll.kernel32.SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL)
    except Exception:
        pass
    for _ in range(4):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(0.15)
    try:
        ctypes.windll.kernel32.MoveFileExW(path, None, MOVEFILE_DELAY_UNTIL_REBOOT)
    except Exception:
        pass
    return not os.path.exists(path)


def _lnk_matches_product(entry_name: str, lnk_path: str, expected: set, dir_lower: str, exe_lower: str, prefix_lower: str) -> bool:
    low = entry_name.lower()
    if low in expected:
        return True
    if prefix_lower and low.startswith(prefix_lower):
        return True
    if not low.endswith('.lnk'):
        return False
    # Pure-Python MS-SHLLINK binary parse (handles renamed & arbitrary-language Desktop shortcuts!)
    targets, workdir = _parse_lnk_info(lnk_path)
    wd_low = workdir.lower()
    if dir_lower and wd_low.startswith(dir_lower):
        return True
    for tgt in targets:
        tlow = tgt.lower()
        if dir_lower and tlow.startswith(dir_lower):
            return True
        if exe_lower and (tlow == exe_lower or tlow.endswith('\\' + exe_lower) or tlow.endswith('/' + exe_lower)):
            return True
    # Fallback raw bytes check (covers 8.3 short paths or embedded strings)
    try:
        raw = open(lnk_path, 'rb').read(16384).lower()
        if dir_lower and (dir_lower.encode('ascii', 'ignore') in raw or dir_lower.encode('utf-16le') in raw):
            return True
        if exe_lower and (exe_lower.encode('ascii', 'ignore') in raw or exe_lower.encode('utf-16le') in raw):
            return True
    except OSError:
        pass
    return False


def remove_shortcuts(lnk_names, target_exe: str = '', install_dir: str = '', product_prefix: str = '') -> tuple:
    """Thoroughly remove PortPier shortcuts across ALL Desktop & Start Menu locations in <0.2s (zero PowerShell!).

    Returns (removed_paths, remaining_paths).
    """
    if sys.platform != 'win32':
        return ([], [])
    if isinstance(lnk_names, str):
        lnk_names = [lnk_names]
    expected = {n.lower() for n in lnk_names if n}
    exe_lower = os.path.basename(target_exe).lower() if target_exe else ''
    dir_lower = os.path.abspath(install_dir).lower() if install_dir else (
        os.path.dirname(os.path.abspath(target_exe)).lower() if target_exe else ''
    )
    prefix_lower = product_prefix.lower() if product_prefix else ''

    manifest_paths = _load_manifest(install_dir)
    removed = []

    # Pass 1: Delete exact paths saved in shortcuts_manifest.json immediately
    for mp in manifest_paths:
        if os.path.isfile(mp) and _force_remove_file(mp):
            removed.append(mp)

    # Pass 2: Sweep ALL Registry + CSIDL + User Desktop & Start Menu folders
    checked_dirs = resolve_all_shortcut_dirs(extra_paths=manifest_paths)
    for d in checked_dirs:
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            full = os.path.join(d, entry)
            if not os.path.isfile(full):
                continue
            if _lnk_matches_product(entry, full, expected, dir_lower, exe_lower, prefix_lower):
                if _force_remove_file(full):
                    removed.append(full)

    # Clean empty PortPier subfolder in Start Menu\Programs if present
    for d in checked_dirs:
        sub = os.path.join(d, 'PortPier')
        if os.path.isdir(sub):
            try:
                if not os.listdir(sub):
                    os.rmdir(sub)
            except OSError:
                pass

    # Pass 3: Verify zero remaining shortcuts
    remaining = []
    for mp in manifest_paths:
        if os.path.isfile(mp):
            remaining.append(mp)
    for d in resolve_all_shortcut_dirs(extra_paths=manifest_paths):
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            full = os.path.join(d, entry)
            if os.path.isfile(full) and _lnk_matches_product(entry, full, expected, dir_lower, exe_lower, prefix_lower):
                remaining.append(full)

    removed = list(dict.fromkeys(removed))
    remaining = list(dict.fromkeys(remaining))
    refresh_shell_icons()
    return (removed, remaining)


def detect_system_lang() -> str:
    """Detect current Windows user UI language preference ('zh' or 'en')."""
    if sys.platform == 'win32':
        try:
            k32 = ctypes.windll.kernel32
            # Prefer user's Windows display UI language (GetUserDefaultUILanguage), fallback to system UI language
            lang_id = 0
            if hasattr(k32, 'GetUserDefaultUILanguage'):
                lang_id = int(k32.GetUserDefaultUILanguage())
            elif hasattr(k32, 'GetSystemDefaultUILanguage'):
                lang_id = int(k32.GetSystemDefaultUILanguage())
            if lang_id:
                primary = lang_id & 0x3FF  # Primary language ID: 0x04 = Chinese
                return 'zh' if primary == 0x04 else 'en'
        except Exception:
            pass
    try:
        import locale
        loc = (locale.getlocale()[0] or os.environ.get('LANG') or '').lower()
        if loc.startswith('zh'):
            return 'zh'
        if loc:
            return 'en'
    except Exception:
        pass
    return 'en'


def detect_preferred_lang(cfg_filename: str, dst: str, cli_lang: str = None) -> str:
    """Resolve user's preferred UI language ('zh' or 'en') in strict priority order:
    1) Explicit --lang=en|zh argument
    2) Saved ui_lang in installed config.json / client_config.json (user's habit in web console)
    3) Saved installer_lang.txt in install dir
    4) Current Windows user display language (GetUserDefaultUILanguage)
    """
    if cli_lang in ('zh', 'en'):
        return cli_lang
    if dst and os.path.isdir(dst):
        cfgp = os.path.join(dst, cfg_filename)
        if os.path.isfile(cfgp):
            try:
                data = json.load(open(cfgp, 'r', encoding='utf-8'))
                if isinstance(data, dict):
                    ul = str(data.get('ui_lang') or '').strip().lower()
                    if ul in ('zh', 'en'):
                        return ul
            except Exception:
                pass
        lp = os.path.join(dst, 'installer_lang.txt')
        if os.path.isfile(lp):
            try:
                ul = open(lp, 'r', encoding='utf-8').read().strip().lower()
                if ul in ('zh', 'en'):
                    return ul
            except Exception:
                pass
    return detect_system_lang()


def save_installer_lang(dst: str, lang: str):
    if not dst or lang not in ('zh', 'en'):
        return
    try:
        with open(os.path.join(dst, 'installer_lang.txt'), 'w', encoding='utf-8') as f:
            f.write(lang + '\n')
    except OSError:
        pass


def clean_install_dir_files(dst: str):
    """Remove all program files & subdirs inside dst except the running uninstall.exe itself."""
    if sys.platform != 'win32' or not dst or not os.path.isdir(dst):
        return
    cur_exe = os.path.normcase(os.path.realpath(sys.executable))
    try:
        for entry in os.listdir(dst):
            fp = os.path.join(dst, entry)
            if os.path.normcase(os.path.realpath(fp)) == cur_exe:
                continue
            try:
                if os.path.isdir(fp):
                    import shutil
                    shutil.rmtree(fp, ignore_errors=True)
                else:
                    _force_remove_file(fp)
            except OSError:
                pass
    except OSError:
        pass


def schedule_remove_install_dir(dst: str):
    """After uninstall.exe exits, silently remove the install directory (including uninstall.exe itself)."""
    if sys.platform != 'win32':
        return
    dst = os.path.realpath(os.path.abspath(dst))
    if not os.path.isdir(dst):
        return
    has_marker = (
        os.path.isfile(os.path.join(dst, 'uninstall.exe'))
        or os.path.isfile(os.path.join(dst, 'portpier_server.exe'))
        or os.path.isfile(os.path.join(dst, 'portpier_client.exe'))
    )
    if not has_marker:
        return
    # First remove everything except the currently running uninstall.exe immediately
    clean_install_dir_files(dst)
    q = dst.replace('"', '')
    tmp = os.environ.get('TEMP', 'C:\\Windows\\Temp').replace('"', '')
    cmd = 'ping 127.0.0.1 -n 3 >nul & cd /d "' + tmp + '" & rd /s /q "' + q + '"'
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        subprocess.Popen(cmd, shell=True, creationflags=CREATE_NO_WINDOW, startupinfo=si, close_fds=True)
        time.sleep(0.15)
    except Exception:
        try:
            ctypes.windll.kernel32.MoveFileExW(dst, None, MOVEFILE_DELAY_UNTIL_REBOOT)
        except Exception:
            pass
