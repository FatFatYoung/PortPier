"""
Native Win32 System Tray Icon for PortPier Server (pure ctypes, zero third-party dependencies).
Auto-detects platform: silently returns None on Linux / macOS.
"""
import ctypes
import os
import sys
import threading
import webbrowser

WM_USER = 0x0400
WM_TRAYICON = WM_USER + 1
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_LBUTTONDBLCLK = 0x0203
WM_LBUTTONUP = 0x0202
WM_RBUTTONUP = 0x0205
WM_NULL = 0x0000

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIM_SETVERSION = 0x00000004

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

TPM_RIGHTBUTTON = 0x0002
TPM_RETURNCMD = 0x0100

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800

IDI_APPLICATION = 32512
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040

IDM_OPEN = 1001
IDM_EXIT = 1002


class _POINT(ctypes.Structure):
    _fields_ = [('x', ctypes.c_long), ('y', ctypes.c_long)]


class _MSG(ctypes.Structure):
    _fields_ = [
        ('hwnd', ctypes.c_void_p),
        ('message', ctypes.c_uint),
        ('wParam', ctypes.c_size_t),
        ('lParam', ctypes.c_ssize_t),
        ('time', ctypes.c_uint),
        ('pt', _POINT),
    ]


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ('style', ctypes.c_uint),
        ('lpfnWndProc', ctypes.c_void_p),
        ('cbClsExtra', ctypes.c_int),
        ('cbWndExtra', ctypes.c_int),
        ('hInstance', ctypes.c_void_p),
        ('hIcon', ctypes.c_void_p),
        ('hCursor', ctypes.c_void_p),
        ('hbrBackground', ctypes.c_void_p),
        ('lpszMenuName', ctypes.c_wchar_p),
        ('lpszClassName', ctypes.c_wchar_p),
    ]


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ('cbSize', ctypes.c_uint),
        ('hWnd', ctypes.c_void_p),
        ('uID', ctypes.c_uint),
        ('uFlags', ctypes.c_uint),
        ('uCallbackMessage', ctypes.c_uint),
        ('hIcon', ctypes.c_void_p),
        ('szTip', ctypes.c_wchar * 128),
        ('dwState', ctypes.c_uint),
        ('dwStateMask', ctypes.c_uint),
        ('szInfo', ctypes.c_wchar * 256),
        ('uTimeoutOrVersion', ctypes.c_uint),
        ('szInfoTitle', ctypes.c_wchar * 64),
        ('dwInfoFlags', ctypes.c_uint),
    ]


class TrayIcon:
    """Lightweight native Win32 tray icon with Open Console / Exit menu."""

    def __init__(self, tooltip: str, console_url: str, lang_fn, on_exit):
        self.tooltip = tooltip
        self.console_url = console_url
        self.lang_fn = lang_fn
        self.on_exit = on_exit
        self._thread = None
        self._ready = threading.Event()
        self._hwnd = None
        self._nid = None
        self._stop_flag = False
        self._wndproc_ref = None
        self._hicon = None

    def start(self, timeout: float = 3.0):
        if sys.platform != 'win32':
            return False
        self._thread = threading.Thread(target=self._run, name='portpier-server-tray', daemon=True)
        self._thread.start()
        self._ready.wait(timeout=timeout)
        return self._hwnd is not None

    def stop(self):
        self._stop_flag = True
        if sys.platform == 'win32' and self._hwnd:
            try:
                user32 = ctypes.windll.user32
                user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run(self):
        try:
            user32 = ctypes.windll.user32
            shell32 = ctypes.windll.shell32
            kernel32 = ctypes.windll.kernel32

            LRESULT = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)
            user32.DefWindowProcW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
            user32.DefWindowProcW.restype = LRESULT
            user32.CreateWindowExW.argtypes = [
                ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ]
            user32.CreateWindowExW.restype = ctypes.c_void_p
            user32.CreatePopupMenu.restype = ctypes.c_void_p
            user32.AppendMenuW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_wchar_p]
            user32.TrackPopupMenu.argtypes = [
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int,
                ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
            ]
            user32.DestroyMenu.argtypes = [ctypes.c_void_p]
            user32.DestroyWindow.argtypes = [ctypes.c_void_p]
            user32.PostQuitMessage.argtypes = [ctypes.c_int]
            user32.LoadIconW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            user32.LoadIconW.restype = ctypes.c_void_p
            shell32.ExtractIconW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint]
            shell32.ExtractIconW.restype = ctypes.c_void_p

            def _open_console():
                try:
                    webbrowser.open(self.console_url)
                except Exception:
                    pass

            def _show_menu(hwnd):
                is_zh = (self.lang_fn() or 'zh') == 'zh'
                m_open = '打开管理页' if is_zh else 'Open Web Console'
                m_exit = '退出服务端' if is_zh else 'Exit Server'
                hmenu = user32.CreatePopupMenu()
                user32.AppendMenuW(hmenu, MF_STRING, IDM_OPEN, m_open)
                user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                user32.AppendMenuW(hmenu, MF_STRING, IDM_EXIT, m_exit)
                pt = _POINT()
                user32.GetCursorPos(ctypes.byref(pt))
                user32.SetForegroundWindow(hwnd)
                cmd = user32.TrackPopupMenu(
                    hmenu, TPM_RIGHTBUTTON | TPM_RETURNCMD, pt.x, pt.y, 0, hwnd, None
                )
                user32.DestroyMenu(hmenu)
                if cmd == IDM_OPEN:
                    _open_console()
                elif cmd == IDM_EXIT:
                    user32.DestroyWindow(hwnd)

            def _wndproc(hwnd, msg, wparam, lparam):
                try:
                    if msg == WM_TRAYICON:
                        if lparam in (WM_LBUTTONDBLCLK, WM_LBUTTONUP):
                            _open_console()
                            return 0
                        if lparam == WM_RBUTTONUP:
                            _show_menu(hwnd)
                            return 0
                    elif msg == WM_COMMAND:
                        cmd = wparam & 0xFFFF
                        if cmd == IDM_OPEN:
                            _open_console()
                        elif cmd == IDM_EXIT:
                            user32.DestroyWindow(hwnd)
                        return 0
                    elif msg == WM_CLOSE:
                        user32.DestroyWindow(hwnd)
                        return 0
                    elif msg == WM_DESTROY:
                        if self._nid:
                            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
                        user32.PostQuitMessage(0)
                        return 0
                except Exception:
                    pass
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            self._wndproc_ref = WNDPROC(_wndproc)
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = 'PortPierServerTrayWnd_%d' % os.getpid()

            wc = _WNDCLASSW()
            wc.lpfnWndProc = ctypes.cast(self._wndproc_ref, ctypes.c_void_p)
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(
                0, cls_name, 'PortPierServerTray', 0,
                0, 0, 0, 0,
                None, None, hinst, None,
            )
            if not hwnd:
                self._ready.set()
                return
            self._hwnd = hwnd

            # Prefer embedded icon from current exe; fallback to standard application icon
            hicon = None
            if getattr(sys, 'frozen', False):
                try:
                    hicon = shell32.ExtractIconW(hinst, sys.executable, 0)
                except Exception:
                    hicon = None
            if not hicon:
                hicon = user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION))
            self._hicon = hicon

            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
            nid.uCallbackMessage = WM_TRAYICON
            nid.hIcon = hicon
            nid.szTip = self.tooltip[:127]
            self._nid = nid
            shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
            self._ready.set()

            msg = _MSG()
            while not self._stop_flag and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            self._ready.set()
        finally:
            self._hwnd = None
            if not self._stop_flag and self.on_exit:
                try:
                    self.on_exit()
                except Exception:
                    pass
