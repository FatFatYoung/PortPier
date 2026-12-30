# -*- coding: utf-8 -*-
"""
PortPier Server Windows Installer & Uninstaller (aligned with PortFleet installer).
- First screen: English (default) / 简体中文
- Fixed install directory: %SystemDrive%\\PortPierServer
- Registers logon auto-start task ("PortPierServer"), creates Desktop & Start Menu shortcuts ("PortPier Server"),
  emits uninstall.exe into install dir, and starts portpier_server.exe (system tray + web console on 127.0.0.1:28763).
- Supports --uninstall / uninstall.exe.
"""
import ctypes
import json
import os
import subprocess
import sys
import time
import zipfile

_SRC_DIR = sys._MEIPASS if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
import shortcuts as sc

VERSION = '2.0.0.0'
PRODUCT_NAME = 'PortPier Server'
DIR_NAME = 'PortPierServer'
TASK_NAME = 'PortPierServer'
EXE_NAME = 'portpier_server.exe'
LNK_NAME = 'PortPier Server.lnk'
MUTEX_NAME = 'Global\\PortPierServer_Installer_Mutex'
PORT = 28763
CREATE_NO_WINDOW = 0x08000000
MB_OK = 0x0
MB_ICONINFO = 0x40
MB_ICONERROR = 0x10
MB_TOPMOST = 0x00040000

STR = {
    'en': {
        'win_install': 'PortPier Server Install',
        'win_uninstall': 'PortPier Server Uninstall',
        'win_install_done': 'PortPier Server Install Complete',
        'win_uninstall_done': 'PortPier Server Uninstall Complete',
        'prep_install': 'Preparing to install...',
        'prep_uninstall': 'Preparing to uninstall...',
        'step_release': 'Extracting program files to %s ...',
        'step_autostart': 'Registering auto-start at logon (task "%s")...' % TASK_NAME,
        'step_start': 'Starting server (system tray + web console)...',
        'step_stop': 'Stopping server...',
        'step_unregister': 'Removing auto-start task & shortcuts...',
        'done_install': '✓ Install complete',
        'done_uninstall': '✓ Uninstall complete',
        'fail_install': '✗ Install failed',
        'fail_uninstall': '✗ Uninstall failed',
        'err_suffix': '\n\nIf this keeps failing, please take a screenshot and contact support.',
        'err_payload': 'Installer data missing: payload.zip not found (package may be corrupted, please re-download)',
        'err_mainexe': 'Main program not found after extraction: %s',
        'err_task': 'Failed to register auto-start task (code %d): %s',
        'body_install': (
            'Install location: %s\n'
            'Auto-start: registered (runs when Windows logs on)\n'
            'Service: started in background (system tray icon active)\n'
            'Shortcuts: 1 Desktop + 1 Start Menu shortcut created\n\n'
            'Web Console: http://127.0.0.1:%d\n'
            'Default account: admin / admin (password change required at first login)\n'
            'Exit: right-click the tray icon -> Exit Server\n'
            'Uninstall: double-click %s\\uninstall.exe'
        ),
        'body_uninstall': 'Server stopped, auto-start task removed, and %d shortcut(s) deleted.\n\nClick OK / Close to finish and remove the install folder:\n%s',
        'msg_install_ok': (
            'PortPier Server installed successfully!\n\n'
            'Location: %s\n'
            'Web Console: http://127.0.0.1:%d\n'
            'Default account: admin / admin\n'
            'Desktop & Start Menu shortcut created (1 each).'
        ),
        'msg_uninstall_ok': (
            'PortPier Server uninstalled successfully!\n\n'
            '• Server stopped\n'
            '• Auto-start task removed\n'
            '• Desktop & Start Menu shortcuts removed: %d\n\n'
            'Click OK to close and remove install folder:\n%s'
        ),
        'close': 'OK / Close',
    },
    'zh': {
        'win_install': 'PortPier 服务端安装',
        'win_uninstall': 'PortPier 服务端卸载',
        'win_install_done': 'PortPier 服务端安装完成',
        'win_uninstall_done': 'PortPier 服务端卸载完成',
        'prep_install': '准备安装...',
        'prep_uninstall': '准备卸载...',
        'step_release': '正在释放程序文件到 %s ...',
        'step_autostart': '正在注册开机自启（计划任务 %s）...' % TASK_NAME,
        'step_start': '正在启动服务端（系统托盘 + 管理台）...',
        'step_stop': '正在停止服务端...',
        'step_unregister': '正在移除开机自启与快捷方式...',
        'done_install': '✓ 安装完成',
        'done_uninstall': '✓ 卸载完成',
        'fail_install': '✗ 安装失败',
        'fail_uninstall': '✗ 卸载失败',
        'err_suffix': '\n\n如反复失败，请截图联系技术支持。',
        'err_payload': '安装包数据缺失：未找到 payload.zip（安装包可能被破坏，请重新下载）',
        'err_mainexe': '释放文件后未找到主程序：%s',
        'err_task': '开机自启注册失败（代码 %d）：%s',
        'body_install': (
            '安装位置：%s\n'
            '开机自启：已注册（登录 Windows 后自动运行）\n'
            '服务状态：已启动（后台运行，右下角系统托盘可随时打开或退出）\n'
            '快捷方式：已创建（桌面 1 个、开始菜单 1 个，双击打开管理页）\n\n'
            '管理页：http://127.0.0.1:%d\n'
            '默认账号：admin / admin（首次登录需修改密码）\n'
            '退出：右键右下角托盘图标 → 退出服务端\n'
            '卸载：双击 %s\\uninstall.exe'
        ),
        'body_uninstall': '服务端已停止，开机自启已移除，桌面与开始菜单快捷方式已清除（共 %d 个）。\n\n点击「确定」将关闭窗口并自动清理安装目录：%s',
        'msg_install_ok': (
            'PortPier 服务端安装完成！\n\n'
            '安装位置：%s\n'
            '管理页：http://127.0.0.1:%d\n'
            '默认账号：admin / admin\n'
            '已在桌面与开始菜单各创建 1 个快捷方式。'
        ),
        'msg_uninstall_ok': (
            'PortPier 服务端卸载完成！\n\n'
            '• 服务端已停止运行\n'
            '• 开机自启计划任务已删除\n'
            '• 桌面与开始菜单快捷方式已清除（共 %d 个）\n\n'
            '点击「确定」将关闭窗口并自动清理安装目录：\n%s'
        ),
        'close': '确 定',
    },
}


def is_admin() -> bool:
    try:
        fn = ctypes.windll.shell32.IsUserAnAdmin
        fn.argtypes = []
        fn.restype = ctypes.c_int
        return fn() != 0
    except Exception:
        return False


def msgbox(text: str, title: str = PRODUCT_NAME, flags: int = MB_OK | MB_ICONINFO | MB_TOPMOST):
    try:
        fn = ctypes.windll.user32.MessageBoxW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        fn(None, str(text), str(title), flags)
    except Exception:
        pass


def relaunch_as_admin():
    params = ' '.join('"%s"' % a for a in sys.argv[1:])
    try:
        fn = ctypes.windll.shell32.ShellExecuteW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        fn.restype = ctypes.c_void_p
        fn(None, 'runas', sys.executable, params, None, 1)
    except Exception:
        pass


def install_dir() -> str:
    home = os.environ.get('PORTPIER_SERVER_HOME')
    if home:
        return os.path.abspath(home.strip())
    return os.path.join(os.environ.get('SystemDrive', 'C:') + os.sep, DIR_NAME)


def find_payload() -> str:
    base = sys._MEIPASS if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, 'payload.zip')


def quiet(cmd):
    return subprocess.run(cmd, creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=120)


def unlock_dst(dst: str):
    try:
        cur_pid = os.getpid()
        ppid = os.getppid()
        r = subprocess.run(['tasklist', '/fi', 'IMAGENAME eq ' + EXE_NAME, '/fo', 'csv', '/nh'],
                           creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=5)
        for line in (r.stdout or b'').decode('gbk', 'replace').splitlines():
            parts = [p.strip().strip('"') for p in line.split('","')]
            if len(parts) < 2 or parts[0].strip('"').lower() != EXE_NAME.lower():
                continue
            try:
                pid = int(parts[1].strip('"'))
            except ValueError:
                continue
            if pid in (cur_pid, ppid):
                continue
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'],
                           creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=5)
    except Exception:
        pass


def single_instance():
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.GetLastError.argtypes = []
    k32.GetLastError.restype = ctypes.c_uint32
    mu = k32.CreateMutexW(None, False, MUTEX_NAME)
    if k32.GetLastError() == 183:
        msgbox(
            'The installer is already running, please wait.\n安装程序已在运行，请稍候。',
            PRODUCT_NAME, MB_OK | MB_ICONINFO | MB_TOPMOST,
        )
        sys.exit(0)
    return mu


def _shortcuts(action: str, dst: str):
    exe = os.path.join(dst, EXE_NAME)
    if action == 'create':
        # First clear any stale/duplicate shortcuts from earlier versions, then create ONLY ONE canonical shortcut!
        sc.remove_shortcuts([LNK_NAME, 'PortPierServer.lnk'], target_exe=exe, install_dir=dst, product_prefix='portpier server')
        sc.create_shortcuts(LNK_NAME, exe, dst)
    else:
        sc.remove_shortcuts([LNK_NAME, 'PortPierServer.lnk'], target_exe=exe, install_dir=dst, product_prefix='portpier server')


def install_steps(step, T, lang='zh') -> str:
    dst = install_dir()
    payload = find_payload()
    step(T['step_release'] % dst)
    if not os.path.exists(payload):
        raise RuntimeError(T['err_payload'])
    os.makedirs(dst, exist_ok=True)
    exe = os.path.join(dst, EXE_NAME)
    # Gracefully stop existing instance & preserve existing config/db on upgrade
    if os.path.exists(exe):
        try:
            quiet([exe, '--stop', '--quiet', '--data-dir', dst])
            time.sleep(0.8)
        except Exception:
            pass
    unlock_dst(dst)
    old_cfg = None
    cfgp = os.path.join(dst, 'config.json')
    try:
        if os.path.isfile(cfgp):
            old_cfg = json.load(open(cfgp, 'r', encoding='utf-8'))
    except Exception:
        old_cfg = None

    with zipfile.ZipFile(payload) as z:
        last_err = None
        for _ in range(3):
            try:
                z.extractall(dst)
                last_err = None
                break
            except PermissionError as e:
                last_err = e
                unlock_dst(dst)
                time.sleep(1.2)
        if last_err is not None:
            raise last_err

    # Write clean config preserving user's previous settings on upgrade, or installing selected language on fresh install
    try:
        if old_cfg is not None:
            cfg = old_cfg
        else:
            ex_cfg = os.path.join(dst, 'config.example.json')
            cfg = json.load(open(ex_cfg, 'r', encoding='utf-8')) if os.path.isfile(ex_cfg) else {}
            cfg['ui_lang'] = 'zh' if lang == 'zh' else 'en'
        tmp = cfgp + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfgp)
        sc.save_installer_lang(dst, str(cfg.get('ui_lang') or lang).strip().lower())
    except Exception:
        pass

    if not os.path.isfile(exe):
        raise RuntimeError(T['err_mainexe'] % exe)

    # Register auto-start scheduled task & Desktop / Start Menu shortcuts (same model as PortFleet)
    step(T['step_autostart'])
    r = quiet(['schtasks', '/create', '/f', '/tn', TASK_NAME, '/tr', '"%s" --autostart' % exe,
               '/sc', 'onlogon', '/rl', 'highest'])
    if r.returncode != 0:
        err = (r.stderr or b'').decode('gbk', 'replace')[:300]
        raise RuntimeError(T['err_task'] % (r.returncode, err or '-'))
    _shortcuts('create', dst)

    # Start main program in background (system tray + ready-then-open browser console)
    step(T['step_start'])
    subprocess.Popen([exe], cwd=dst, creationflags=0x00000008 | 0x00000200 | CREATE_NO_WINDOW)
    time.sleep(1.5)
    return dst


def stop_service_fast(dst: str):
    """Fast PID-scoped stop of main server process inside dst (<0.5s, no 20s PyInstaller respawn)."""
    stop_file = os.path.join(dst, 'portpier_server.stop')
    pid_file = os.path.join(dst, 'portpier_server.pid')
    try:
        open(stop_file, 'w', encoding='utf-8').write('stop')
    except OSError:
        pass
    killed = False
    try:
        cur_pid = os.getpid()
        ppid = os.getppid()
        r = subprocess.run(['tasklist', '/fi', 'IMAGENAME eq ' + EXE_NAME, '/fo', 'csv', '/nh'],
                           creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=5)
        for line in (r.stdout or b'').decode('gbk', 'replace').splitlines():
            parts = [p.strip().strip('"') for p in line.split('","')]
            if len(parts) < 2 or parts[0].strip('"').lower() != EXE_NAME.lower():
                continue
            try:
                pid = int(parts[1].strip('"'))
            except ValueError:
                continue
            if pid in (cur_pid, ppid):
                continue
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'],
                           creationflags=CREATE_NO_WINDOW, capture_output=True, timeout=5)
            killed = True
    except Exception:
        pass
    if killed:
        time.sleep(0.4)
    for fp in (stop_file, pid_file):
        try:
            if os.path.exists(fp):
                os.remove(fp)
        except OSError:
            pass


def uninstall_steps(step, T) -> tuple:
    dst = install_dir()
    exe = os.path.join(dst, EXE_NAME)
    step(T['step_stop'])
    stop_service_fast(dst)
    step(T['step_unregister'])
    try:
        quiet(['schtasks', '/end', '/tn', TASK_NAME])
        quiet(['schtasks', '/delete', '/f', '/tn', TASK_NAME])
    except Exception:
        pass
    removed, remaining = sc.remove_shortcuts(
        [LNK_NAME, 'PortPierServer.lnk'],
        target_exe=exe,
        install_dir=dst,
        product_prefix='portpier server',
    )
    if remaining:
        time.sleep(0.25)
        r2, remaining = sc.remove_shortcuts(
            [LNK_NAME, 'PortPierServer.lnk'],
            target_exe=exe,
            install_dir=dst,
            product_prefix='portpier server',
        )
        removed = list(dict.fromkeys(removed + r2))
    return dst, removed, remaining


def choose_lang(default_lang: str = None) -> str:
    import tkinter as tk
    init_lang = default_lang if default_lang in ('zh', 'en') else sc.detect_system_lang()
    root = tk.Tk()
    root.title('PortPier Server Installer')
    root.geometry('360x200')
    root.resizable(False, False)
    root.attributes('-topmost', True)
    var = tk.StringVar(value=init_lang)
    tk.Label(root, text='Please select language / 请选择语言',
             font=('Microsoft YaHei', 11, 'bold')).pack(pady=(22, 10))
    tk.Radiobutton(root, text='简体中文 (Chinese)', variable=var, value='zh',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=88)
    tk.Radiobutton(root, text='English', variable=var, value='en',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=88)
    chosen = {'lang': init_lang}

    def ok():
        chosen['lang'] = var.get()
        root.destroy()

    def cancel():
        chosen['cancelled'] = True
        root.destroy()

    btns = tk.Frame(root)
    btns.pack(pady=14)
    tk.Button(btns, text='OK / 确定', width=12, command=ok).pack(side='left', padx=6)
    tk.Button(btns, text='Cancel / 取消', width=12, command=cancel).pack(side='left', padx=6)
    root.protocol('WM_DELETE_WINDOW', cancel)
    root.mainloop()
    if chosen.get('cancelled'):
        sys.exit(0)
    return chosen['lang']


def run_window(mode: str, lang: str):
    import tkinter as tk
    state = {'lang': lang if lang in ('zh', 'en') else sc.detect_system_lang()}

    root = tk.Tk()
    root.geometry('530x365')
    root.resizable(False, False)
    root.attributes('-topmost', True)
    root.after(5000, lambda: root.attributes('-topmost', False))

    hdr = tk.Frame(root)
    hdr.pack(fill='x', padx=20, pady=(14, 2))
    title_var = tk.StringVar(value='')
    tk.Label(hdr, textvariable=title_var, font=('Microsoft YaHei', 13, 'bold'), anchor='w').pack(side='left')
    lang_btn_var = tk.StringVar(value='')
    status = tk.StringVar(value='')
    body = tk.StringVar(value='')
    close_txt = tk.StringVar(value='')

    def apply_lang_ui():
        cur_lang = state['lang']
        T = STR[cur_lang]
        if mode == 'install':
            root.title(T['win_install'])
            title_var.set('%s v%s' % (PRODUCT_NAME, VERSION))
            if not close_btn.winfo_ismapped():
                status.set(T['prep_install'])
        else:
            root.title(T['win_uninstall'])
            title_var.set('%s v%s' % (PRODUCT_NAME, VERSION))
            if not close_btn.winfo_ismapped():
                status.set(T['prep_uninstall'])
        lang_btn_var.set('English' if cur_lang == 'zh' else '中文')
        close_txt.set(T['close'])

    def toggle_lang():
        state['lang'] = 'en' if state['lang'] == 'zh' else 'zh'
        apply_lang_ui()
        if state.get('done_info'):
            info = state['done_info']
            T = STR[state['lang']]
            if mode == 'install':
                status.set(T['done_install'])
                body.set(T['body_install'] % (info['dst'], PORT, info['dst']))
            else:
                status.set(T['done_uninstall'])
                txt = T['body_uninstall'] % (info['removed_cnt'], info['dst'])
                if info['remaining']:
                    txt += '\n\nWarning: some shortcuts could not be removed yet:\n' + '\n'.join(info['remaining'])
                body.set(txt)
        elif state.get('err_msg'):
            T = STR[state['lang']]
            status.set(T['fail_install'] if mode == 'install' else T['fail_uninstall'])

    if mode == 'uninstall':
        tk.Button(hdr, textvariable=lang_btn_var, width=8, command=toggle_lang).pack(side='right')

    tk.Label(root, textvariable=status, font=('Microsoft YaHei', 10), wraplength=490,
             justify='left', anchor='w').pack(fill='x', padx=20, pady=6)
    body_lbl = tk.Label(root, textvariable=body, font=('Microsoft YaHei', 9),
                        wraplength=490, justify='left', anchor='w', fg='#444444')
    body_lbl.pack(fill='both', expand=True, padx=20, pady=4)
    close_btn = tk.Button(root, textvariable=close_txt, width=12)
    apply_lang_ui()

    def step(key_or_text, is_key=False):
        T = STR[state['lang']]
        status.set(T[key_or_text] if is_key else key_or_text)
        try:
            root.deiconify()
            root.lift()
            root.update_idletasks()
            root.update()
        except Exception:
            pass

    def finish():
        T = STR[state['lang']]
        uninst_dst = {'path': None}
        def on_close():
            root.destroy()
            if uninst_dst['path']:
                sc.schedule_remove_install_dir(uninst_dst['path'])
        root.protocol('WM_DELETE_WINDOW', on_close)
        close_btn.config(command=on_close)
        try:
            if mode == 'install':
                dst = install_steps(step, T, state['lang'])
                removed_cnt = 0
                remaining = []
            else:
                # Capture language before uninstalling (while config.json still exists!)
                dst, removed, remaining = uninstall_steps(step, T)
                removed_cnt = len(removed)
                uninst_dst['path'] = dst
        except Exception as e:
            T = STR[state['lang']]
            err_msg = '%s%s' % (e, T['err_suffix'])
            state['err_msg'] = err_msg
            status.set(T['fail_install'] if mode == 'install' else T['fail_uninstall'])
            body_lbl.config(fg='#c0392b')
            body.set(err_msg)
            root.deiconify(); root.lift(); root.focus_force()
            msgbox(err_msg, T['fail_install'] if mode == 'install' else T['fail_uninstall'], MB_OK | MB_ICONERROR | MB_TOPMOST)
            close_btn.pack(pady=(0, 16))
            return
        T = STR[state['lang']]
        state['done_info'] = {'dst': dst, 'removed_cnt': removed_cnt, 'remaining': remaining}
        root.deiconify(); root.lift(); root.focus_force()
        status.set(T['done_install'] if mode == 'install' else T['done_uninstall'])
        if mode == 'install':
            body.set(T['body_install'] % (dst, PORT, dst))
        else:
            txt = T['body_uninstall'] % (removed_cnt, dst)
            if remaining:
                txt += '\n\nWarning: some shortcuts could not be removed yet:\n' + '\n'.join(remaining)
            body.set(txt)
        close_btn.pack(pady=(0, 16))
        # Explicit topmost system notification in the user's preferred language!
        if mode == 'install':
            msgbox(T['msg_install_ok'] % (dst, PORT), T['win_install_done'], MB_OK | MB_ICONINFO | MB_TOPMOST)
        else:
            msgbox(T['msg_uninstall_ok'] % (removed_cnt, dst), T['win_uninstall_done'], MB_OK | MB_ICONINFO | MB_TOPMOST)
            on_close()

    root.after(100, finish)
    root.mainloop()


if __name__ == '__main__':
    args = sys.argv[1:]
    is_uninst = ('--uninstall' in args) or os.path.basename(sys.executable).lower().startswith('uninstall')
    mode = 'uninstall' if is_uninst else 'install'
    cli_lang = next((a.split('=', 1)[1] for a in args if a.startswith('--lang=')), None)
    lang = sc.detect_preferred_lang('config.json', install_dir(), cli_lang)
    if not is_admin():
        if '--quiet' not in args:
            relaunch_as_admin()
            sys.exit(0)
    single_instance()
    if '--quiet' in args:
        try:
            if mode == 'install':
                install_steps(lambda s: None, STR[lang], lang)
            else:
                uninstall_steps(lambda s: None, STR[lang])
            sys.exit(0)
        except Exception as e:
            if sys.stderr is not None:
                sys.stderr.write('%s failed: %s\n' % (mode, e))
            sys.exit(1)
    if not is_uninst and cli_lang not in ('zh', 'en'):
        lang = choose_lang(default_lang=lang)
    run_window(mode, lang)
