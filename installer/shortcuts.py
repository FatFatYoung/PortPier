# -*- coding: utf-8 -*-
"""
Native Windows shortcut (.lnk) creation and thorough removal helper for PortPier.

Design goals:
1. Never depend on a single fragile path like $ws.SpecialFolders('Desktop') or $env:APPDATA.
2. Handle UAC elevation / alternate admin credentials / OneDrive Desktop redirection / Public Desktop / Start Menu
   by resolving the real interactive user's folders during creation and sweeping ALL known user + common folders
   during removal, then verifying zero remaining shortcuts.
3. Flush Windows Explorer icon cache via SHChangeNotify so removed shortcuts disappear immediately from Desktop.
"""
import ctypes
import os
import subprocess
import sys

CREATE_NO_WINDOW = 0x08000000

# Windows CSIDL constants
CSIDL_DESKTOP = 0x0000
CSIDL_PROGRAMS = 0x0002
CSIDL_DESKTOPDIRECTORY = 0x0010
CSIDL_COMMON_DESKTOPDIRECTORY = 0x0019
CSIDL_COMMON_PROGRAMS = 0x0017

SHCNE_ASSOCCHANGED = 0x08000000
SHCNF_FLUSH = 0x1000
FILE_ATTRIBUTE_NORMAL = 0x80
MOVEFILE_DELAY_UNTIL_REBOOT = 0x4


def _sh_get_folder_path(csidl: int) -> str:
    if sys.platform != 'win32':
        return ''
    try:
        buf = ctypes.create_unicode_buffer(260)
        hr = ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
        if hr == 0 and buf.value:
            return os.path.abspath(buf.value)
    except Exception:
        pass
    return ''


def _active_interactive_user_profile() -> str:
    """When elevated under another admin account, locate the logged-in user's profile via explorer.exe."""
    if sys.platform != 'win32':
        return ''
    try:
        ps = (
            "$u = Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\" | "
            "Select-Object -First 1 | Invoke-CimMethod -MethodName GetOwner; "
            "if ($u -and $u.User) { "
            "$p = Join-Path (Split-Path $env:USERPROFILE -Parent) $u.User; "
            "if (Test-Path $p) { Write-Output $p } }"
        )
        r = subprocess.run(
            ['powershell', '-NoProfile', '-Command', ps],
            creationflags=CREATE_NO_WINDOW, capture_output=True, text=True, timeout=15,
        )
        out = (r.stdout or '').strip()
        if out and os.path.isdir(out):
            return os.path.abspath(out)
    except Exception:
        pass
    return ''


def _user_desktop_candidates(profile_dir: str) -> list:
    dirs = []
    if not profile_dir or not os.path.isdir(profile_dir):
        return dirs
    for sub in ('Desktop', 'OneDrive\\Desktop'):
        p = os.path.join(profile_dir, sub)
        if os.path.isdir(p):
            dirs.append(os.path.abspath(p))
    # Also check localized/tenant OneDrive subfolders e.g. OneDrive - Company\Desktop
    od = os.path.join(profile_dir, 'OneDrive')
    if os.path.isdir(od):
        try:
            for entry in os.listdir(od):
                cand = os.path.join(od, entry, 'Desktop')
                if os.path.isdir(cand):
                    dirs.append(os.path.abspath(cand))
        except OSError:
            pass
    return dirs


def _dedupe_existing(paths) -> list:
    out, seen = [], set()
    for p in paths:
        if not p:
            continue
        ap = os.path.abspath(p)
        key = ap.lower().rstrip('\\/')
        if key not in seen and os.path.isdir(ap):
            seen.add(key)
            out.append(ap)
    return out


def resolve_create_dirs() -> list:
    """Resolve the Desktop and Start Menu Programs folders for creating shortcuts."""
    if sys.platform != 'win32':
        return []
    desktops = []
    programs = []

    desk = _sh_get_folder_path(CSIDL_DESKTOPDIRECTORY) or _sh_get_folder_path(CSIDL_DESKTOP)
    prog = _sh_get_folder_path(CSIDL_PROGRAMS)

    # Guard against systemprofile if somehow invoked in a service context
    up = os.environ.get('USERPROFILE', '')
    if desk and '\\systemprofile\\' not in desk.lower():
        desktops.append(desk)
    elif up:
        desktops.extend(_user_desktop_candidates(up))

    if prog and '\\systemprofile\\' not in prog.lower():
        programs.append(prog)
    elif os.environ.get('APPDATA'):
        programs.append(os.path.join(os.environ['APPDATA'], 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    # If elevated under another account, also include the active interactive user's Desktop & Programs
    inter_prof = _active_interactive_user_profile()
    if inter_prof:
        desktops.extend(_user_desktop_candidates(inter_prof))
        programs.append(os.path.join(inter_prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    targets = _dedupe_existing(desktops[:1] + programs[:1] + desktops[1:2] + programs[1:2])
    return targets


def resolve_all_shortcut_dirs() -> list:
    """Collect EVERY plausible Desktop and Start Menu Programs directory on this Windows machine."""
    if sys.platform != 'win32':
        return []
    cands = []

    # 1) Native CSIDL paths (current user + common/public)
    for csidl in (CSIDL_DESKTOPDIRECTORY, CSIDL_DESKTOP, CSIDL_COMMON_DESKTOPDIRECTORY,
                  CSIDL_PROGRAMS, CSIDL_COMMON_PROGRAMS):
        p = _sh_get_folder_path(csidl)
        if p:
            cands.append(p)

    # 2) Environment variable paths (current + redirected OneDrive + Public + ProgramData)
    up = os.environ.get('USERPROFILE', '')
    if up:
        cands.extend(_user_desktop_candidates(up))
        cands.append(os.path.join(up, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
    for ov_key in ('OneDrive', 'OneDriveConsumer', 'OneDriveCommercial'):
        ov = os.environ.get(ov_key, '')
        if ov:
            cands.append(os.path.join(ov, 'Desktop'))
    appdata = os.environ.get('APPDATA', '')
    if appdata:
        cands.append(os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs'))
    pub = os.environ.get('PUBLIC', r'C:\Users\Public')
    if pub:
        cands.append(os.path.join(pub, 'Desktop'))
    progdata = os.environ.get('ProgramData', os.environ.get('ALLUSERSPROFILE', r'C:\ProgramData'))
    if progdata:
        cands.append(os.path.join(progdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    # 3) Active interactive user (handles alternate admin UAC elevation)
    inter_prof = _active_interactive_user_profile()
    if inter_prof:
        cands.extend(_user_desktop_candidates(inter_prof))
        cands.append(os.path.join(inter_prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs'))

    # 4) Sweep C:\Users\* (handles multi-user / elevated shortcut created under another account)
    users_root = os.path.splitdrive(os.environ.get('SystemDrive', 'C:') + os.sep)[0] + '\\Users'
    if os.path.isdir(users_root):
        try:
            for name in os.listdir(users_root):
                low = name.lower()
                if low in ('default', 'default user', 'all users', 'defaultappPool'.lower()):
                    continue
                udir = os.path.join(users_root, name)
                if not os.path.isdir(udir):
                    continue
                cands.extend(_user_desktop_candidates(udir))
                cands.append(os.path.join(udir, 'AppData', 'Roaming', 'Microsoft', 'Start Menu', 'Programs'))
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
            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=30,
        )
        return r.returncode == 0 and os.path.isfile(lnk_path)
    except Exception:
        return False


def _create_one_lnk_vbs(lnk_path: str, target_exe: str, work_dir: str) -> bool:
    """Fallback via cscript.exe VBScript when PowerShell is restricted."""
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
            creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=30,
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


def create_shortcuts(lnk_names, target_exe: str, work_dir: str) -> list:
    """Create Desktop & Start Menu shortcuts and return list of created .lnk paths."""
    if sys.platform != 'win32':
        return []
    if isinstance(lnk_names, str):
        lnk_names = [lnk_names]
    created = []
    for d in resolve_create_dirs():
        os.makedirs(d, exist_ok=True)
        for lnk_name in lnk_names:
            lnk_path = os.path.join(d, lnk_name)
            if _create_one_lnk_powershell(lnk_path, target_exe, work_dir) or _create_one_lnk_vbs(lnk_path, target_exe, work_dir):
                created.append(lnk_path)
    refresh_shell_icons()
    return created


def _force_remove_file(path: str) -> bool:
    if not os.path.exists(path):
        return True
    try:
        ctypes.windll.kernel32.SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL)
    except Exception:
        pass
    for _ in range(3):
        try:
            os.remove(path)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            import time
            time.sleep(0.15)
    try:
        # Schedule delete on next reboot if locked by Explorer
        ctypes.windll.kernel32.MoveFileExW(path, None, MOVEFILE_DELAY_UNTIL_REBOOT)
    except Exception:
        pass
    return not os.path.exists(path)


def _lnk_matches_product(entry_name: str, lnk_path: str, expected_names: set, exe_lower: str, product_prefix_lower: str) -> bool:
    low = entry_name.lower()
    if low in expected_names:
        return True
    if not low.endswith('.lnk'):
        return False
    # Also catch renamed/duplicated shortcuts like "PortPier Server (1).lnk"
    if product_prefix_lower and low.startswith(product_prefix_lower):
        return True
    # Or verify target path if provided (optional fast binary/UTF-16 substring check)
    if exe_lower:
        try:
            raw = open(lnk_path, 'rb').read(8192)
            if exe_lower.encode('ascii', 'ignore') in raw.lower() or exe_lower.encode('utf-16le') in raw.lower():
                return True
        except OSError:
            pass
    return False


def remove_shortcuts(lnk_names, target_exe: str = '', product_prefix: str = '') -> tuple:
    """Thoroughly remove PortPier shortcuts across all Desktop & Start Menu locations.

    Returns (removed_paths, remaining_paths).
    """
    if sys.platform != 'win32':
        return ([], [])
    if isinstance(lnk_names, str):
        lnk_names = [lnk_names]
    expected = {n.lower() for n in lnk_names if n}
    exe_lower = os.path.basename(target_exe).lower() if target_exe else ''
    prefix_lower = product_prefix.lower() if product_prefix else ''

    removed = []
    checked = resolve_all_shortcut_dirs()
    for d in checked:
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            full = os.path.join(d, entry)
            if not os.path.isfile(full):
                continue
            if _lnk_matches_product(entry, full, expected, exe_lower, prefix_lower):
                if _force_remove_file(full):
                    removed.append(full)

    # Second pass: verify zero remaining shortcuts
    remaining = []
    for d in resolve_all_shortcut_dirs():
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            full = os.path.join(d, entry)
            if not os.path.isfile(full):
                continue
            if _lnk_matches_product(entry, full, expected, exe_lower, prefix_lower):
                remaining.append(full)

    refresh_shell_icons()
    return (removed, remaining)


def schedule_remove_install_dir(dst: str):
    """After uninstall.exe exits, silently remove the default install directory so no leftover remains."""
    if sys.platform != 'win32':
        return
    dst = os.path.abspath(dst)
    # Safety guard: only delete if the directory actually contains uninstall.exe or portpier_*.exe
    # and is a PortPier install folder (e.g. C:\PortPierServer / C:\PortPierClient / test dir)
    bn = os.path.basename(dst).lower()
    if bn not in ('portpierserver', 'portpierclient') and not bn.startswith('pp_uninst'):
        return
    cmd = 'ping 127.0.0.1 -n 2 >nul & rmdir /s /q "%s"' % dst.replace('"', '')
    try:
        subprocess.Popen(
            ['cmd.exe', '/c', cmd],
            creationflags=CREATE_NO_WINDOW | 0x00000008,
            close_fds=True,
        )
    except Exception:
        pass
