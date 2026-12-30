# -*- coding: utf-8 -*-
"""
PortPier Client Windows Installer & Uninstaller (aligned with PortFleet installer).
- First screen: 简体中文 (default) / English
- Fixed install directory: %SystemDrive%\\PortPierClient
- Registers logon auto-start task ("PortPierClient"), creates Desktop & Start Menu shortcuts ("PortPier Client"),
  emits uninstall.exe into install dir, and starts portpier_client.exe (system tray + web console on 127.0.0.1:28764).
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
PRODUCT_NAME = 'PortPier Client'
DIR_NAME = 'PortPierClient'
TASK_NAME = 'PortPierClient'
EXE_NAME = 'portpier_client.exe'
LNK_NAME = 'PortPier Client.lnk'
MUTEX_NAME = 'Global\\PortPierClient_Installer_Mutex'
PORT = 28764
CREATE_NO_WINDOW = 0x08000000

STR = {
    'en': {
        'win_install': 'PortPier Client Install',
        'win_uninstall': 'PortPier Client Uninstall',
        'prep_install': 'Preparing to install...',
        'prep_uninstall': 'Preparing to uninstall...',
        'step_release': 'Extracting program files to %s ...',
        'step_autostart': 'Registering auto-start at logon (task "%s")...' % TASK_NAME,
        'step_start': 'Starting client (system tray + web console)...',
        'step_stop': 'Stopping client...',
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
            'Client: started in background (system tray icon active)\n'
            'Shortcuts: created (Desktop, Start Menu; double-click opens the web console)\n\n'
            'Web Console: http://127.0.0.1:%d\n'
            'Default account: admin / admin (password change required at first login)\n'
            'Exit: right-click the tray icon -> Exit Client\n'
            'Uninstall: double-click %s\\uninstall.exe'
        ),
        'body_uninstall': 'Client stopped, auto-start task and shortcuts removed.\n\nClick Close to finish and remove the install folder:\n%s',
        'close': 'Close',
    },
    'zh': {
        'win_install': 'PortPier 客户端安装',
        'win_uninstall': 'PortPier 客户端卸载',
        'prep_install': '准备安装...',
        'prep_uninstall': '准备卸载...',
        'step_release': '正在释放程序文件到 %s ...',
        'step_autostart': '正在注册开机自启（计划任务 %s）...' % TASK_NAME,
        'step_start': '正在启动客户端（系统托盘 + 管理台）...',
        'step_stop': '正在停止客户端...',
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
            '客户端状态：已启动（后台运行，右下角系统托盘可随时打开或退出）\n'
            '快捷方式：已创建（桌面、开始菜单，双击打开管理页）\n\n'
            '管理页：http://127.0.0.1:%d\n'
            '默认账号：admin / admin（首次登录需修改密码）\n'
            '退出：右键右下角托盘图标 → 退出客户端\n'
            '卸载：双击 %s\\uninstall.exe'
        ),
        'body_uninstall': '客户端已停止，开机自启与桌面/开始菜单快捷方式已全部清除。\n\n点击「关闭」将自动清理安装目录：%s',
        'close': '关 闭',
    },
}


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def relaunch_as_admin():
    params = ' '.join('"%s"' % a for a in sys.argv[1:])
    ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, None, 0)


def install_dir() -> str:
    home = os.environ.get('PORTPIER_CLIENT_HOME')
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
        ps = (
            "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "
            "$_.ExecutablePath.StartsWith('%s\\') -and $_.ProcessId -ne %d } | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
        ) % (dst.replace("'", "''"), os.getpid())
        quiet(['powershell', '-NoProfile', '-Command', ps])
    except Exception:
        pass


def single_instance():
    k32 = ctypes.windll.kernel32
    mu = k32.CreateMutexW(None, False, MUTEX_NAME)
    if k32.GetLastError() == 183:
        ctypes.windll.user32.MessageBoxW(
            None,
            'The installer is already running, please wait.\n安装程序已在运行，请稍候。',
            PRODUCT_NAME, 0x40,
        )
        sys.exit(0)
    return mu


def _shortcuts(action: str, dst: str):
    exe = os.path.join(dst, EXE_NAME)
    if action == 'create':
        sc.create_shortcuts([LNK_NAME, 'PortPierClient.lnk'], exe, dst)
    else:
        sc.remove_shortcuts([LNK_NAME, 'PortPierClient.lnk'], target_exe=exe, product_prefix='portpier client')


def install_steps(step, T, lang='zh') -> str:
    dst = install_dir()
    payload = find_payload()
    step(T['step_release'] % dst)
    if not os.path.exists(payload):
        raise RuntimeError(T['err_payload'])
    os.makedirs(dst, exist_ok=True)
    exe = os.path.join(dst, EXE_NAME)
    if os.path.exists(exe):
        try:
            quiet([exe, '--stop', '--quiet', '--data-dir', dst])
            time.sleep(0.8)
        except Exception:
            pass
    unlock_dst(dst)
    old_cfg = None
    old_rules = None
    cfgp = os.path.join(dst, 'client_config.json')
    rulesp = os.path.join(dst, 'client_rules.json')
    try:
        if os.path.isfile(cfgp):
            old_cfg = json.load(open(cfgp, 'r', encoding='utf-8'))
    except Exception:
        old_cfg = None
    try:
        if os.path.isfile(rulesp):
            old_rules = json.load(open(rulesp, 'r', encoding='utf-8'))
    except Exception:
        old_rules = None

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

    try:
        if old_cfg is not None:
            cfg = old_cfg
        else:
            ex_cfg = os.path.join(dst, 'client_config.example.json')
            cfg = json.load(open(ex_cfg, 'r', encoding='utf-8')) if os.path.isfile(ex_cfg) else {}
            cfg['ui_lang'] = 'zh' if lang == 'zh' else 'en'
        tmp = cfgp + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfgp)
        if old_rules is not None:
            with open(rulesp, 'w', encoding='utf-8') as f:
                json.dump(old_rules, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if not os.path.isfile(exe):
        raise RuntimeError(T['err_mainexe'] % exe)

    step(T['step_autostart'])
    r = quiet(['schtasks', '/create', '/f', '/tn', TASK_NAME, '/tr', '"%s" --autostart' % exe,
               '/sc', 'onlogon', '/rl', 'highest'])
    if r.returncode != 0:
        err = (r.stderr or b'').decode('gbk', 'replace')[:300]
        raise RuntimeError(T['err_task'] % (r.returncode, err or '-'))
    _shortcuts('create', dst)

    step(T['step_start'])
    subprocess.Popen([exe], cwd=dst, creationflags=0x00000008 | 0x00000200 | CREATE_NO_WINDOW)
    time.sleep(1.5)
    return dst


def uninstall_steps(step, T) -> tuple:
    dst = install_dir()
    step(T['step_stop'])
    exe = os.path.join(dst, EXE_NAME)
    if os.path.isfile(exe):
        try:
            quiet([exe, '--stop', '--quiet', '--data-dir', dst])
            time.sleep(0.8)
        except Exception:
            pass
    step(T['step_unregister'])
    quiet(['schtasks', '/end', '/tn', TASK_NAME])
    quiet(['schtasks', '/delete', '/f', '/tn', TASK_NAME])
    sc.remove_shortcuts([LNK_NAME, 'PortPierClient.lnk'], target_exe=exe, product_prefix='portpier client')
    time.sleep(0.3)
    _, remaining = sc.remove_shortcuts([LNK_NAME, 'PortPierClient.lnk'], target_exe=exe, product_prefix='portpier client')
    unlock_dst(dst)
    return dst, remaining


def choose_lang() -> str:
    import tkinter as tk
    root = tk.Tk()
    root.title('PortPier Client Installer')
    root.geometry('360x190')
    root.resizable(False, False)
    root.attributes('-topmost', True)
    var = tk.StringVar(value='zh')
    tk.Label(root, text='Please select language / 请选择语言',
             font=('Microsoft YaHei', 11, 'bold')).pack(pady=(24, 12))
    tk.Radiobutton(root, text='简体中文', variable=var, value='zh',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=100)
    tk.Radiobutton(root, text='English', variable=var, value='en',
                   font=('Microsoft YaHei', 10)).pack(anchor='w', padx=100)
    chosen = {'lang': 'zh'}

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
    T = STR[lang]
    root = tk.Tk()
    root.title(T['win_install'] if mode == 'install' else T['win_uninstall'])
    root.geometry('530x350')
    root.resizable(False, False)
    root.attributes('-topmost', True)
    root.after(5000, lambda: root.attributes('-topmost', False))

    tk.Label(root, text='%s v%s' % (PRODUCT_NAME, VERSION),
             font=('Microsoft YaHei', 14, 'bold')).pack(pady=(16, 2))
    status = tk.StringVar(value=T['prep_install'] if mode == 'install' else T['prep_uninstall'])
    tk.Label(root, textvariable=status, font=('Microsoft YaHei', 10), wraplength=490,
             justify='left', anchor='w').pack(fill='x', padx=20, pady=6)
    body = tk.StringVar(value='')
    body_lbl = tk.Label(root, textvariable=body, font=('Microsoft YaHei', 9),
                        wraplength=490, justify='left', anchor='w', fg='#444444')
    body_lbl.pack(fill='both', expand=True, padx=20, pady=4)
    close_btn = tk.Button(root, text=T['close'], width=10, command=root.destroy)

    def step(text):
        status.set(text)
        root.update()

    def finish():
        uninst_dst = {'path': None}
        def on_close():
            root.destroy()
            if uninst_dst['path']:
                sc.schedule_remove_install_dir(uninst_dst['path'])
        close_btn.config(command=on_close)
        try:
            if mode == 'install':
                dst = install_steps(step, T, lang)
                remaining = []
            else:
                dst, remaining = uninstall_steps(step, T)
                uninst_dst['path'] = dst
        except Exception as e:
            status.set(T['fail_install'] if mode == 'install' else T['fail_uninstall'])
            body_lbl.config(fg='#c0392b')
            body.set('%s%s' % (e, T['err_suffix']))
            close_btn.pack(pady=(0, 16))
            return
        status.set(T['done_install'] if mode == 'install' else T['done_uninstall'])
        txt = T['body_install'] % (dst, PORT, dst) if mode == 'install' else T['body_uninstall'] % dst
        if mode == 'uninstall' and remaining:
            txt += '\n\nWarning: some shortcuts could not be removed yet:\n' + '\n'.join(remaining)
        body.set(txt)
        close_btn.pack(pady=(0, 16))

    root.after(100, finish)
    root.mainloop()


if __name__ == '__main__':
    args = sys.argv[1:]
    is_uninst = ('--uninstall' in args) or os.path.basename(sys.executable).lower().startswith('uninstall')
    mode = 'uninstall' if is_uninst else 'install'
    if not is_admin():
        relaunch_as_admin()
        sys.exit(0)
    single_instance()
    lang = next((a.split('=', 1)[1] for a in args if a.startswith('--lang=')), None)
    if lang not in ('zh', 'en'):
        lang = 'zh'
    if '--quiet' in args:
        try:
            if mode == 'install':
                install_steps(lambda s: None, STR[lang], lang)
            else:
                uninstall_steps(lambda s: None, STR[lang])
            sys.exit(0)
        except Exception as e:
            sys.stderr.write('%s failed: %s\n' % (mode, e))
            sys.exit(1)
    if not is_uninst and lang not in [a.split('=', 1)[1] for a in args if a.startswith('--lang=')]:
        lang = choose_lang()
    run_window(mode, lang)
