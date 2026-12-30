"""
PortPier Relay Server — cross-platform main entry point.
Aligned with PortFleet's proven Windows service/tray/shortcut model and headless Linux/macOS support:
- Single-instance mutex guard (double-click when already running simply opens the web console)
- Ready-then-open browser (polls TCP socket before opening http://127.0.0.1:<port>/ so it never races)
- Native Win32 system tray icon (Open Console / Exit) on Windows; silent headless daemon on Linux/macOS
- Supports --autostart (silent background), --stop, --install, --uninstall, --no-open, --host, --port, --data-dir
"""
import argparse
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time

FROZEN = getattr(sys, 'frozen', False)
if FROZEN:
    SRC_DIR = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(sys.executable)))
    EXE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    SRC_DIR = os.path.dirname(os.path.abspath(__file__))
    EXE_DIR = SRC_DIR

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)
_INST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'installer')
if not FROZEN and os.path.isdir(_INST_DIR):
    _INST_DIR = os.path.abspath(_INST_DIR)
    if _INST_DIR not in sys.path:
        sys.path.insert(0, _INST_DIR)

import common as cmn
from server_web import ServerWebApp, VERSION
from tray import TrayIcon
import shortcuts as sc

TASK_NAME = 'PortPierServer'
MUTEX_NAME = 'Global\\PortPierServer_Service_Mutex'
DEFAULT_PORT = 28763
CREATE_NO_WINDOW = 0x08000000


def _quiet_run(cmd):
    return subprocess.run(cmd, creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=120)


def _msgbox(text: str, flags: int = 0x40):
    try:
        ctypes.windll.user32.MessageBoxW(0, text, 'PortPier Server', flags)
    except Exception:
        pass


def _T(lang: str, zh: str, en: str) -> str:
    return zh if lang == 'zh' else en


def _is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _relaunch_as_admin() -> bool:
    try:
        params = ' '.join('"%s"' % a for a in sys.argv[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def _acquire_singleton():
    if sys.platform != 'win32':
        return True
    k32 = ctypes.windll.kernel32
    for _ in range(6):
        try:
            mu = k32.CreateMutexW(None, False, MUTEX_NAME)
        except Exception:
            return True
        if not mu:
            return True
        if k32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            k32.CloseHandle(mu)
            time.sleep(1)
            continue
        return mu
    return None


def _singleton_exists() -> bool:
    if sys.platform != 'win32':
        return False
    try:
        k32 = ctypes.windll.kernel32
        h = k32.OpenMutexW(0x00100000, False, MUTEX_NAME)
        if h:
            k32.CloseHandle(h)
            return True
    except Exception:
        pass
    return False


def _port_ready(host: str, port: int, timeout: float = 15.0) -> bool:
    probe_host = '127.0.0.1' if host in ('', '0.0.0.0') else host
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection((probe_host, port), 1.0)
            s.close()
            return True
        except Exception:
            time.sleep(0.25)
    return False


def _open_console_when_ready(host: str, port: int, log_fn=None, timeout: float = 15.0):
    url = 'http://127.0.0.1:%d/' % port
    if _port_ready(host, port, timeout=timeout):
        try:
            os.startfile(url)
        except Exception:
            import webbrowser
            webbrowser.open(url)
        if log_fn:
            log_fn('opened web console %s' % url)
        return True
    if log_fn:
        log_fn('timed out waiting for web console on port %d' % port)
    return False


def _product_procs(app_dir: str) -> list:
    if sys.platform != 'win32':
        return []
    out = []
    try:
        dst_norm = os.path.abspath(app_dir).lower().rstrip('\\')
        cur_pid = os.getpid()
        r = _quiet_run(['tasklist', '/fo', 'csv', '/nh'])
        for line in (r.stdout or b'').decode('gbk', 'replace').splitlines():
            parts = [p.strip().strip('"') for p in line.split('","')]
            if len(parts) < 2 or parts[0].strip('"').lower() != 'portpier_server.exe':
                continue
            try:
                pid = int(parts[1].strip('"'))
            except ValueError:
                continue
            if pid == cur_pid:
                continue
            r2 = _quiet_run(['wmic', 'process', 'where', 'ProcessId=%d' % pid, 'get', 'ExecutablePath', '/value'])
            val = ''
            for ln in (r2.stdout or b'').decode('gbk', 'replace').splitlines():
                if ln.lower().startswith('executablepath='):
                    val = ln.split('=', 1)[1].strip().strip('"').lower()
            if val and (val == dst_norm or val.startswith(dst_norm + '\\')):
                out.append(pid)
    except Exception:
        pass
    return out


def _stop_service(app_dir: str, quiet_mode: bool = False) -> int:
    stop_file = os.path.join(app_dir, 'portpier_server.stop')
    pid_file = os.path.join(app_dir, 'portpier_server.pid')
    try:
        with open(stop_file, 'w', encoding='utf-8') as f:
            f.write('stop')
    except OSError:
        pass
    procs = _product_procs(app_dir)
    if procs or _singleton_exists():
        for _ in range(6):
            time.sleep(0.35)
            if not _singleton_exists():
                break
    for p in _product_procs(app_dir):
        try:
            _quiet_run(['taskkill', '/PID', str(p), '/T', '/F'])
        except Exception:
            pass
    for fp in (stop_file, pid_file):
        try:
            if os.path.exists(fp):
                os.remove(fp)
        except OSError:
            pass
    return 0


def _setup_shortcuts(app_dir: str, exe_path: str):
    if sys.platform != 'win32':
        return
    sc.remove_shortcuts(['PortPier Server.lnk', 'PortPierServer.lnk'], target_exe=exe_path, install_dir=app_dir, product_prefix='portpier server')
    sc.create_shortcuts('PortPier Server.lnk', exe_path, app_dir)


def _remove_shortcuts(app_dir: str = ''):
    if sys.platform != 'win32':
        return
    exe_path = os.path.join(app_dir, 'portpier_server.exe') if app_dir else ''
    sc.remove_shortcuts(['PortPier Server.lnk', 'PortPierServer.lnk'], target_exe=exe_path, install_dir=app_dir, product_prefix='portpier server')


def _do_install(app_dir: str, lang: str = 'zh') -> int:
    exe = os.path.join(app_dir, 'portpier_server.exe') if FROZEN else os.path.abspath(__file__)
    tr = '"%s" --autostart' % exe if FROZEN else '"%s" "%s" --autostart --data-dir "%s""' % (sys.executable, exe, app_dir)
    r = _quiet_run(['schtasks', '/create', '/f', '/tn', TASK_NAME, '/tr', tr, '/sc', 'onlogon', '/rl', 'highest'])
    if r.returncode != 0:
        err = (r.stderr or b'').decode('gbk', 'replace')[:300]
        raise RuntimeError('schtasks failed (%d): %s' % (r.returncode, err or '-'))
    _setup_shortcuts(app_dir, exe)
    return 0


def _do_uninstall(app_dir: str, lang: str = 'zh') -> int:
    if not _is_admin():
        if '--quiet' not in sys.argv and _relaunch_as_admin():
            return 0
        _msgbox(_T(lang, '需要管理员权限才能卸载。', 'Administrator rights are required to uninstall.'), 0x10)
        return 1
    _stop_service(app_dir, quiet_mode=True)
    _quiet_run(['schtasks', '/end', '/tn', TASK_NAME])
    _quiet_run(['schtasks', '/delete', '/f', '/tn', TASK_NAME])
    _remove_shortcuts(app_dir)
    return 0


def main():
    raw_argv = sys.argv[1:]
    is_autostart = '--autostart' in raw_argv
    is_stop = '--stop' in raw_argv
    is_install = '--install' in raw_argv
    is_uninstall = '--uninstall' in raw_argv
    is_quiet = '--quiet' in raw_argv

    parser = argparse.ArgumentParser(description='PortPier Relay Server (Cross-platform Web Edition)')
    parser.add_argument('--host', default='', help='Bind web console host')
    parser.add_argument('--port', type=int, default=0, help='Bind web console port (default: 28763)')
    parser.add_argument('--no-open', action='store_true', help='Do not open browser on launch')
    parser.add_argument('--data-dir', default='', help='Directory for config, DB, and logs')
    parser.add_argument('--no-auto-start', action='store_true', help='Start web console without auto-starting relay server')
    args, _ = parser.parse_known_args(raw_argv)

    data_dir = os.path.abspath(args.data_dir) if args.data_dir else EXE_DIR

    if is_stop:
        sys.exit(_stop_service(data_dir, quiet_mode=is_quiet))
    if is_install:
        sys.exit(_do_install(data_dir))
    if is_uninstall:
        try:
            ulang = sc.detect_preferred_lang('config.json', data_dir)
        except Exception:
            ulang = 'zh'
        sys.exit(_do_uninstall(data_dir, ulang))

    log_dir = os.path.join(data_dir, 'logs')
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, 'launcher.log')

    def _log(msg: str):
        line = '%s [server-main] %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), msg)
        try:
            with open(log_path, 'a', encoding='utf-8', errors='replace') as f:
                f.write(line)
        except OSError:
            pass
        if sys.stdout is not None:
            try:
                sys.stdout.write(line)
                sys.stdout.flush()
            except Exception:
                pass

    # In frozen windowless Windows builds, protect stdout/stderr from None
    if FROZEN and sys.platform == 'win32' and sys.stdout is None:
        try:
            lf = open(log_path, 'a', encoding='utf-8', errors='replace', buffering=1)
            sys.stdout = sys.stderr = lf
        except Exception:
            pass

    app_mgr = ServerWebApp(data_dir=data_dir)
    cfg = app_mgr.load_config()
    bind_host = args.host or ('127.0.0.1' if cfg.get('admin_mode', 'local') == 'local' else '0.0.0.0')
    bind_port = args.port or int(cfg.get('web_port', DEFAULT_PORT))
    is_win = cmn.detect_os_family() == 'windows'
    want_open = is_win and (not args.no_open) and (not is_autostart)

    # Windows single-instance mutex guard (aligned with PortFleet):
    # If already running, double-click simply opens the web console and exits!
    mutex = None
    if is_win:
        mutex = _acquire_singleton()
        if mutex is None:
            _log('another PortPier Server instance is already running')
            if want_open:
                _open_console_when_ready(bind_host, bind_port, _log, timeout=8.0)
            return

    stop_file = os.path.join(data_dir, 'portpier_server.stop')
    pid_file = os.path.join(data_dir, 'portpier_server.pid')
    try:
        if os.path.exists(stop_file):
            os.remove(stop_file)
    except OSError:
        pass
    try:
        with open(pid_file, 'w', encoding='utf-8') as f:
            f.write(str(os.getpid()))
    except OSError:
        pass

    _log('PortPier Server v%s starting on %s:%d (OS: %s, autostart=%s)' % (
        VERSION, bind_host, bind_port, cmn.detect_os_family(), is_autostart,
    ))

    tray_holder = {'tray': None}
    exit_triggered = threading.Event()

    def _on_tray_exit():
        _log('tray exit requested, shutting down server...')
        try:
            app_mgr.stop_web()
        except Exception:
            pass
        exit_triggered.set()

    def _on_web_ready(actual_port: int):
        _log('web console ready on http://127.0.0.1:%d/ (preferred=%d)' % (actual_port, bind_port))
        try:
            with open(os.path.join(data_dir, 'portpier_server.port'), 'w', encoding='utf-8') as f:
                f.write(str(actual_port))
        except OSError:
            pass
        if is_win:
            actual_url = 'http://127.0.0.1:%d/' % actual_port
            tray = TrayIcon(
                tooltip='PortPier Server v%s (%d)' % (VERSION, actual_port),
                console_url=actual_url,
                lang_fn=lambda: app_mgr.load_config().get('ui_lang', 'zh'),
                on_exit=_on_tray_exit,
            )
            tray.start(timeout=1.5)
            tray_holder['tray'] = tray
            if want_open:
                threading.Thread(
                    target=_open_console_when_ready,
                    args=('127.0.0.1', actual_port, _log, 10.0),
                    daemon=True,
                ).start()

    if is_win:
        def _watch_stop():
            while not exit_triggered.is_set():
                if os.path.exists(stop_file):
                    try:
                        os.remove(stop_file)
                    except OSError:
                        pass
                    _log('stop file detected, shutting down...')
                    _on_tray_exit()
                    return
                time.sleep(0.5)
        threading.Thread(target=_watch_stop, daemon=True).start()

    try:
        app_mgr.run(host=bind_host, port=bind_port, auto_start=not args.no_auto_start, on_ready=_on_web_ready)
    except KeyboardInterrupt:
        _log('KeyboardInterrupt, stopping server...')
    except OSError as e:
        _log('bind/listen error on %s:%d: %s' % (bind_host, bind_port, e))
        if is_win and not is_autostart:
            is_zh = app_mgr.load_config().get('ui_lang', 'zh') == 'zh'
            _msgbox(
                _T(
                    'zh' if is_zh else 'en',
                    '管理端口 %d 启动失败（%s）。\n可能端口已被其他程序占用，请检查端口配置或托盘运行中的实例。' % (bind_port, e),
                    'Failed to listen on admin port %d (%s).\nThe port may already be in use by another program.' % (bind_port, e),
                ),
                0x10,
            )
        sys.exit(1)
    finally:
        if tray_holder['tray'] is not None:
            tray_holder['tray'].stop()
        try:
            app_mgr.engine.stop()
        except Exception:
            pass
        try:
            if os.path.exists(pid_file):
                os.remove(pid_file)
        except OSError:
            pass


if __name__ == '__main__':
    main()
