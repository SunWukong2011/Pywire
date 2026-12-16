import csv
import ctypes
from ctypes import wintypes
import ipaddress
import math
import os
import queue
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import tkinter as tk
import traceback
from collections import deque
from datetime import datetime
from tkinter import filedialog, messagebox

import customtkinter as ctk
import psutil
import pydivert

# Processes that must never be blocked so Cloudflare WARP stays online
PROTECTED_EXES = {
    "warp-svc.exe",
    "cloudflare warp.exe",
    "cloudflare one.exe",
    "system",
    "idle",
}


# ---------------------------------------------------------------------------
#  Isolated Win32 Definitions & System Tray (Zero Global ctypes Mutation)
# ---------------------------------------------------------------------------

_user32 = ctypes.WinDLL("user32.dll", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32.dll", use_last_error=True)

# 64-bit explicit Win32 types (prevents OverflowError & pydivert handle corruption)
_HWND = ctypes.c_void_p
_WPARAM = ctypes.c_void_p
_LPARAM = ctypes.c_void_p
_LRESULT = ctypes.c_void_p
_HINSTANCE = ctypes.c_void_p
_HICON = ctypes.c_void_p
_HMENU = ctypes.c_void_p
_HDESK = ctypes.c_void_p
_UINT = ctypes.c_uint
_DWORD = ctypes.c_uint32
_BOOL = ctypes.c_int
_UINT_PTR = ctypes.c_uint64

_WM_APP = 0x8000
_TRAY_MSG = _WM_APP + 20
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONUP = 0x0205
_WM_CONTEXTMENU = 0x007B
_WM_CLOSE = 0x0010
_WM_DESTROY = 0x0002

_NIM_ADD = 0
_NIM_MODIFY = 1
_NIM_DELETE = 2
_NIF_MESSAGE = 1
_NIF_ICON = 2
_NIF_TIP = 4
_NIF_INFO = 0x10

_NIIF_INFO = 0x00000001
_NIIF_WARNING = 0x00000002
_NIIF_NOSOUND = 0x00000010

_MF_STRING = 0x0000
_MF_SEPARATOR = 0x0800
_TPM_RETURNCMD = 0x0100
_TPM_NONOTIFY = 0x0080
_TPM_RIGHTBUTTON = 0x0002

_ID_OPEN = 1001
_ID_UNBLOCK_ALL = 1002
_ID_QUIT = 1003


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", _DWORD),
        ("hWnd", _HWND),
        ("uID", _UINT),
        ("uFlags", _UINT),
        ("uCallbackMessage", _UINT),
        ("hIcon", _HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", _DWORD),
        ("dwStateMask", _DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", _UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", _DWORD),
        ("guidItem", _GUID),
        ("hBalloonIcon", _HICON),
    ]


_WNDPROC = ctypes.WINFUNCTYPE(_LRESULT, _HWND, _UINT, _WPARAM, _LPARAM)


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", _UINT),
        ("lpfnWndProc", _WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", _HINSTANCE),
        ("hIcon", _HICON),
        ("hCursor", _HICON),
        ("hbrBackground", ctypes.c_void_p),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", _HWND),
        ("message", _UINT),
        ("wParam", _WPARAM),
        ("lParam", _LPARAM),
        ("time", _DWORD),
        ("pt", _POINT),
        ("lPrivate", _DWORD),
    ]


_user32.DefWindowProcW.argtypes = [_HWND, _UINT, _WPARAM, _LPARAM]
_user32.DefWindowProcW.restype = _LRESULT
_user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
_user32.RegisterClassW.restype = wintypes.ATOM
_user32.CreateWindowExW.argtypes = [
    _DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, _DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    _HWND, _HMENU, _HINSTANCE, ctypes.c_void_p,
]
_user32.CreateWindowExW.restype = _HWND
_user32.DestroyWindow.argtypes = [_HWND]
_user32.DestroyWindow.restype = _BOOL
_user32.PostQuitMessage.argtypes = [ctypes.c_int]
_user32.PostQuitMessage.restype = None
_user32.PostMessageW.argtypes = [_HWND, _UINT, _WPARAM, _LPARAM]
_user32.PostMessageW.restype = _BOOL
_user32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), _HWND, _UINT, _UINT]
_user32.GetMessageW.restype = _BOOL
_user32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
_user32.TranslateMessage.restype = _BOOL
_user32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
_user32.DispatchMessageW.restype = _LRESULT

_user32.CreatePopupMenu.restype = _HMENU
_user32.AppendMenuW.argtypes = [_HMENU, _UINT, _UINT_PTR, wintypes.LPCWSTR]
_user32.AppendMenuW.restype = _BOOL
_user32.DestroyMenu.argtypes = [_HMENU]
_user32.DestroyMenu.restype = _BOOL
_user32.GetCursorPos.argtypes = [ctypes.POINTER(_POINT)]
_user32.GetCursorPos.restype = _BOOL
_user32.SetForegroundWindow.argtypes = [_HWND]
_user32.SetForegroundWindow.restype = _BOOL
_user32.TrackPopupMenu.argtypes = [
    _HMENU, _UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, _HWND, ctypes.c_void_p
]
_user32.TrackPopupMenu.restype = _BOOL

_user32.LoadIconW.argtypes = [_HINSTANCE, wintypes.LPCWSTR]
_user32.LoadIconW.restype = _HICON
_user32.LoadImageW.argtypes = [_HINSTANCE, wintypes.LPCWSTR, _UINT, ctypes.c_int, ctypes.c_int, _UINT]
_user32.LoadImageW.restype = _HICON
_user32.DestroyIcon.argtypes = [_HICON]
_user32.DestroyIcon.restype = _BOOL

_user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
_user32.RegisterWindowMessageW.restype = _UINT
_user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
_user32.FindWindowW.restype = _HWND

_user32.OpenDesktopW.argtypes = [wintypes.LPCWSTR, _DWORD, _BOOL, _DWORD]
_user32.OpenDesktopW.restype = _HDESK
_user32.SetThreadDesktop.argtypes = [_HDESK]
_user32.SetThreadDesktop.restype = _BOOL
_user32.CloseDesktop.argtypes = [_HDESK]
_user32.CloseDesktop.restype = _BOOL

_user32.MessageBoxW.argtypes = [_HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, _UINT]
_user32.MessageBoxW.restype = ctypes.c_int

_kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetModuleHandleW.restype = _HINSTANCE

_shell32.IsUserAnAdmin.argtypes = []
_shell32.IsUserAnAdmin.restype = _BOOL
_shell32.Shell_NotifyIconW.argtypes = [_DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
_shell32.Shell_NotifyIconW.restype = _BOOL
_shell32.ShellExecuteW.argtypes = [
    _HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int
]
_shell32.ShellExecuteW.restype = _HINSTANCE


def is_admin() -> bool:
    try:
        return bool(_shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    """Request UAC elevation cleanly (needed when launched from Start Menu shortcut)."""
    try:
        script = os.path.abspath(__file__)
        extra_args = [a for a in sys.argv[1:] if a != "--elevated-retry"]
        quoted_args = " ".join(f'"{a}"' if " " in a else a for a in extra_args)
        params = f'"{script}" --elevated-retry' + (f" {quoted_args}" if quoted_args else "")
        work_dir = os.path.dirname(script)
        ret = _shell32.ShellExecuteW(None, "runas", sys.executable, params, work_dir, 1)
        return bool(ret and int(ret) > 32)
    except Exception:
        return False


def format_bytes(num_bytes: float) -> str:
    if num_bytes < 0:
        num_bytes = 0.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num_bytes < 1024.0:
            if unit == "B":
                return f"{int(num_bytes)} B"
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} PB"


def format_rate(bytes_per_sec: float) -> str:
    if bytes_per_sec < 1.0:
        return "0 B/s"
    return f"{format_bytes(bytes_per_sec)}/s"


def _get_pywire_icon_path() -> str:
    """Return the absolute path to pywire.ico if it exists next to this script."""
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        ico = os.path.join(base_dir, "pywire.ico")
        if os.path.exists(ico):
            return ico
    except Exception:
        pass
    return ""


class Win32TrayIcon:
    """Isolated Win32 notification icon using explicit 64-bit ctypes WinDLL."""

    def __init__(self, on_open, on_unblock_all, on_quit):
        self.on_open = on_open
        self.on_unblock_all = on_unblock_all
        self.on_quit = on_quit
        self.hwnd: _HWND | None = None
        self.thread: threading.Thread | None = None
        self.nid: _NOTIFYICONDATAW | None = None
        self._custom_icon: _HICON | None = None
        self._icon_lock = threading.Lock()
        self._icon_added = False
        self._wnd_proc = None
        self._ready_event = threading.Event()
        self._wm_taskbar_created = _user32.RegisterWindowMessageW("TaskbarCreated")

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True, name="PyWireTrayThread")
        self.thread.start()
        self._ready_event.wait(timeout=3.0)

    def _ensure_desktop(self):
        try:
            if not _user32.FindWindowW("Shell_TrayWnd", None):
                hdesk = _user32.OpenDesktopW("Default", 0, False, 0x01FF)
                if hdesk:
                    _user32.SetThreadDesktop(hdesk)
                    _user32.CloseDesktop(hdesk)
        except Exception:
            pass

    def _add_icon(self):
        if not self.hwnd:
            return
        with self._icon_lock:
            if not self.nid:
                h_icon = None
                ico_path = _get_pywire_icon_path()
                if ico_path:
                    # 1 = IMAGE_ICON, 0x0010 = LR_LOADFROMFILE
                    h_icon = _user32.LoadImageW(None, ico_path, 1, 16, 16, 0x0010)
                    if h_icon:
                        self._custom_icon = h_icon
                if not h_icon:
                    h_icon = _user32.LoadIconW(None, ctypes.cast(32512, wintypes.LPCWSTR))

                self.nid = _NOTIFYICONDATAW()
                self.nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
                self.nid.hWnd = self.hwnd
                self.nid.uID = 1
                self.nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
                self.nid.uCallbackMessage = _TRAY_MSG
                self.nid.hIcon = h_icon
                self.nid.szTip = "PyWire — Network Monitor & Firewall"

            res = _shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(self.nid))
            self._icon_added = bool(res)

    def _remove_icon(self):
        with self._icon_lock:
            if self.nid and self._icon_added:
                _shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(self.nid))
                self._icon_added = False
            if self._custom_icon:
                _user32.DestroyIcon(self._custom_icon)
                self._custom_icon = None

    def show_balloon(self, title: str, message: str, warning: bool = False):
        """Display a native Windows tray toast notification via isolated Shell_NotifyIconW."""
        if not self.hwnd:
            return
        with self._icon_lock:
            if not self._icon_added:
                return
            info_nid = _NOTIFYICONDATAW()
            info_nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            info_nid.hWnd = self.hwnd
            info_nid.uID = 1
            info_nid.uFlags = _NIF_INFO
            info_nid.szInfoTitle = title[:63]
            info_nid.szInfo = message[:255]
            info_nid.dwInfoFlags = (_NIIF_WARNING if warning else _NIIF_INFO) | _NIIF_NOSOUND
            _shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(info_nid))

    def _show_menu(self):
        hmenu = _user32.CreatePopupMenu()
        if not hmenu:
            return
        _user32.AppendMenuW(hmenu, _MF_STRING, _ID_OPEN, "Open PyWire")
        _user32.AppendMenuW(hmenu, _MF_STRING, _ID_UNBLOCK_ALL, "Unblock All Apps")
        _user32.AppendMenuW(hmenu, _MF_SEPARATOR, 0, None)
        _user32.AppendMenuW(hmenu, _MF_STRING, _ID_QUIT, "Quit")

        _user32.SetForegroundWindow(self.hwnd)
        pt = _POINT()
        _user32.GetCursorPos(ctypes.byref(pt))
        cmd = _user32.TrackPopupMenu(
            hmenu,
            _TPM_RETURNCMD | _TPM_NONOTIFY | _TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            self.hwnd,
            None,
        )
        _user32.PostMessageW(self.hwnd, 0, 0, 0)
        _user32.DestroyMenu(hmenu)

        if cmd == _ID_OPEN and self.on_open:
            self.on_open()
        elif cmd == _ID_UNBLOCK_ALL and self.on_unblock_all:
            self.on_unblock_all()
        elif cmd == _ID_QUIT and self.on_quit:
            self.on_quit()

    def _wnd_proc_handler(self, hwnd, msg, wparam, lparam):
        if msg == _TRAY_MSG:
            evt = (lparam or 0) & 0xFFFF
            if evt in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                if self.on_open:
                    self.on_open()
                return 0
            elif evt in (_WM_RBUTTONUP, _WM_CONTEXTMENU):
                self._show_menu()
                return 0
        elif msg == self._wm_taskbar_created:
            self._add_icon()
            return 0
        elif msg == _WM_CLOSE:
            _user32.DestroyWindow(hwnd)
            return 0
        elif msg == _WM_DESTROY:
            _user32.PostQuitMessage(0)
            return 0
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run(self):
        self._ensure_desktop()
        hinst = _kernel32.GetModuleHandleW(None)
        self._wnd_proc = _WNDPROC(self._wnd_proc_handler)

        wc = _WNDCLASSW()
        wc.hInstance = hinst
        wc.lpszClassName = f"PyWireTrayClass_{os.getpid()}_{int(time.time()*1000)}"
        wc.lpfnWndProc = self._wnd_proc

        _user32.RegisterClassW(ctypes.byref(wc))
        self.hwnd = _user32.CreateWindowExW(
            0,
            wc.lpszClassName,
            "PyWireTrayWindow",
            0,
            0,
            0,
            0,
            0,
            None,
            None,
            hinst,
            None,
        )

        self._add_icon()
        self._ready_event.set()

        msg = _MSG()
        while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

        self._remove_icon()

    def stop(self):
        self._remove_icon()
        if self.hwnd:
            _user32.PostMessageW(self.hwnd, _WM_CLOSE, 0, 0)
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
#  Elevated Windows Task Scheduler Startup Manager & Start Menu Shortcut
# ---------------------------------------------------------------------------

STARTUP_TASK_NAME = "PyWire_Startup"


def is_boot_at_startup_enabled() -> bool:
    """Check if the elevated PyWire Task Scheduler logon task exists."""
    try:
        res = subprocess.run(
            ["schtasks", "/query", "/tn", STARTUP_TASK_NAME],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return res.returncode == 0
    except Exception:
        return False


def set_boot_at_startup(enabled: bool) -> tuple[bool, str]:
    """Register or remove the elevated Task Scheduler ONLOGON task (/rl HIGHEST)."""
    creation_flags = subprocess.CREATE_NO_WINDOW
    if enabled:
        py_dir = os.path.dirname(sys.executable)
        pythonw = os.path.join(py_dir, "pythonw.exe")
        if not os.path.exists(pythonw):
            pythonw = sys.executable

        script_path = os.path.abspath(__file__)
        task_run = f'"{pythonw}" "{script_path}" --minimized'

        cmd = [
            "schtasks",
            "/create",
            "/tn",
            STARTUP_TASK_NAME,
            "/tr",
            task_run,
            "/sc",
            "onlogon",
            "/rl",
            "highest",
            "/f",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, creationflags=creation_flags)
        if res.returncode == 0:
            return True, "Registered PyWire startup task (Elevated / Highest)."
        err = res.stderr.strip() or res.stdout.strip()
        return False, f"Failed to register startup task: {err}"
    else:
        cmd = ["schtasks", "/delete", "/tn", STARTUP_TASK_NAME, "/f"]
        res = subprocess.run(cmd, capture_output=True, text=True, creationflags=creation_flags)
        if res.returncode == 0 or "cannot find" in (res.stderr.lower() + res.stdout.lower()):
            return True, "Removed PyWire startup task."
        err = res.stderr.strip() or res.stdout.strip()
        return False, f"Failed to remove startup task: {err}"


def ensure_start_menu_shortcut(force: bool = False) -> bool:
    """
    Ensure a PyWire shortcut with the custom icon and native 'Run as administrator'
    flag exists in the Start Menu Programs folder.
    """
    try:
        start_menu = os.path.join(
            os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"
        )
        shortcut_path = os.path.join(start_menu, "PyWire.lnk")

        if not force and os.path.exists(shortcut_path):
            # Auto-repair older broken shortcuts (missing RunAsAdmin bit or stray backticks)
            try:
                with open(shortcut_path, "rb") as f:
                    raw = f.read()
                has_runas = len(raw) > 0x15 and bool(raw[0x15] & 0x20)
                has_backtick = b'`"' in raw or "`\"".encode("utf-16-le") in raw
                if has_runas and not has_backtick:
                    return True
            except Exception:
                pass

        py_dir = os.path.dirname(sys.executable)
        pythonw = os.path.join(py_dir, "pythonw.exe")
        if not os.path.exists(pythonw):
            pythonw = sys.executable

        script_path = os.path.abspath(__file__)
        ico_path = _get_pywire_icon_path()
        work_dir = os.path.dirname(script_path)

        # Escape single quotes for PowerShell single-quoted strings; double quotes are literal
        ps_lnk = shortcut_path.replace("'", "''")
        ps_target = pythonw.replace("'", "''")
        ps_args = f'"{script_path}"'.replace("'", "''")
        ps_workdir = work_dir.replace("'", "''")
        ps_ico = f"{ico_path}, 0".replace("'", "''") if ico_path else ""

        ps_cmd = (
            f"$ws = New-Object -ComObject WScript.Shell; "
            f"$s = $ws.CreateShortcut('{ps_lnk}'); "
            f"$s.TargetPath = '{ps_target}'; "
            f"$s.Arguments = '{ps_args}'; "
            f"$s.WorkingDirectory = '{ps_workdir}'; "
            + (f"$s.IconLocation = '{ps_ico}'; " if ps_ico else "")
            + f"$s.Description = 'PyWire — WARP-Safe Network Monitor & Firewall'; "
            f"$s.Save()"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        # Set official MS-SHLLINK SLDF_RUNAS_USER flag (bit 0x20 at offset 0x15)
        # so Start Menu natively elevates PyWire via UAC without silent failures.
        if os.path.exists(shortcut_path):
            with open(shortcut_path, "r+b") as f:
                data = bytearray(f.read())
                if len(data) > 0x15:
                    data[0x15] |= 0x20
                    f.seek(0)
                    f.write(data)
            return True
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
#  Thread-Safe Persistent SQLite Usage Database
# ---------------------------------------------------------------------------

def _db_path() -> str:
    """Return path to %LOCALAPPDATA%/PyWire/pywire_usage.db, creating dir."""
    base = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "PyWire")
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "pywire_usage.db")


class UsageDB:
    """Thread-safe SQLite store for daily per-app traffic (WAL mode)."""

    def __init__(self):
        self._path = _db_path()
        self._db_lock = threading.Lock()
        self._delta_lock = threading.Lock()
        self._closed = False

        self._conn = sqlite3.connect(self._path, check_same_thread=False, timeout=5.0)
        with self._db_lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS usage ("
                "  usage_date TEXT NOT NULL,"
                "  app_key    TEXT NOT NULL,"
                "  app_name   TEXT NOT NULL,"
                "  rx_bytes   INTEGER NOT NULL DEFAULT 0,"
                "  tx_bytes   INTEGER NOT NULL DEFAULT 0,"
                "  PRIMARY KEY (usage_date, app_key)"
                ")"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS known_apps ("
                "  app_key    TEXT PRIMARY KEY,"
                "  app_name   TEXT NOT NULL,"
                "  first_seen TEXT NOT NULL"
                ")"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS settings ("
                "  key   TEXT PRIMARY KEY,"
                "  value TEXT NOT NULL"
                ")"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS alert_log ("
                "  id         INTEGER PRIMARY KEY AUTOINCREMENT,"
                "  created_at TEXT NOT NULL,"
                "  kind       TEXT NOT NULL,"
                "  app_key    TEXT NOT NULL,"
                "  app_name   TEXT NOT NULL,"
                "  message    TEXT NOT NULL"
                ")"
            )
            # Smart first-run seeding so already-used apps don't spam alerts on upgrade
            known_count = self._conn.execute("SELECT COUNT(*) FROM known_apps").fetchone()[0]
            if known_count == 0:
                now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self._conn.execute(
                    "INSERT OR IGNORE INTO known_apps (app_key, app_name, first_seen)"
                    " SELECT DISTINCT app_key, app_name, ? FROM usage",
                    (now_iso,),
                )
            self._conn.commit()

        # In-memory deltas accumulated since last flush: app_key -> {name, rx, tx}
        self._deltas: dict[str, dict] = {}

    def accumulate(self, app_key: str, app_name: str, rx: int, tx: int):
        """Add bytes for one app to the in-memory delta buffer."""
        if rx == 0 and tx == 0:
            return
        with self._delta_lock:
            entry = self._deltas.get(app_key)
            if entry is None:
                self._deltas[app_key] = {"name": app_name, "rx": rx, "tx": tx}
            else:
                entry["name"] = app_name
                entry["rx"] += rx
                entry["tx"] += tx

    def accumulate_batch(self, items: list[tuple[str, str, int, int]]):
        """Batch-add (app_key, app_name, rx, tx) tuples with a single lock acquisition."""
        if not items:
            return
        with self._delta_lock:
            for app_key, app_name, rx, tx in items:
                if rx == 0 and tx == 0:
                    continue
                entry = self._deltas.get(app_key)
                if entry is None:
                    self._deltas[app_key] = {"name": app_name, "rx": rx, "tx": tx}
                else:
                    entry["name"] = app_name
                    entry["rx"] += rx
                    entry["tx"] += tx

    def get_pending_deltas(self) -> dict[str, dict]:
        """Return a snapshot copy of currently unflushed deltas for live UI totals."""
        with self._delta_lock:
            return {
                k: {"name": v["name"], "rx": v["rx"], "tx": v["tx"]}
                for k, v in self._deltas.items()
            }

    def flush(self):
        """Atomically write accumulated deltas to SQLite and clear buffer."""
        with self._delta_lock:
            if not self._deltas:
                return
            snapshot = self._deltas
            self._deltas = {}

        today = datetime.now().strftime("%Y-%m-%d")
        rows = [(today, k, d["name"], d["rx"], d["tx"]) for k, d in snapshot.items()]

        with self._db_lock:
            if self._closed:
                return
            try:
                with self._conn:
                    self._conn.executemany(
                        "INSERT INTO usage (usage_date, app_key, app_name, rx_bytes, tx_bytes)"
                        " VALUES (?, ?, ?, ?, ?)"
                        " ON CONFLICT(usage_date, app_key) DO UPDATE SET"
                        "   rx_bytes = rx_bytes + excluded.rx_bytes,"
                        "   tx_bytes = tx_bytes + excluded.tx_bytes,"
                        "   app_name = excluded.app_name",
                        rows,
                    )
            except Exception:
                # Re-queue deltas so no traffic is lost if a transient DB error occurs
                with self._delta_lock:
                    for app_key, d in snapshot.items():
                        entry = self._deltas.get(app_key)
                        if entry is None:
                            self._deltas[app_key] = d
                        else:
                            entry["rx"] += d["rx"]
                            entry["tx"] += d["tx"]

    def query_today(self) -> dict[str, dict]:
        """Return {app_key: {name, rx, tx}} for today (DB + live unflushed deltas)."""
        today = datetime.now().strftime("%Y-%m-%d")
        with self._db_lock:
            if self._closed:
                return {}
            rows = self._conn.execute(
                "SELECT app_key, app_name, rx_bytes, tx_bytes FROM usage WHERE usage_date = ?",
                (today,),
            ).fetchall()
            pending = self.get_pending_deltas()

        result = {r[0]: {"name": r[1], "rx": r[2], "tx": r[3]} for r in rows}
        for app_key, d in pending.items():
            if app_key in result:
                result[app_key]["rx"] += d["rx"]
                result[app_key]["tx"] += d["tx"]
                result[app_key]["name"] = d["name"]
            else:
                result[app_key] = {"name": d["name"], "rx": d["rx"], "tx": d["tx"]}
        return result

    def query_month(self) -> dict[str, dict]:
        """Return {app_key: {name, rx, tx}} for the current calendar month (DB + live deltas)."""
        prefix = datetime.now().strftime("%Y-%m-")
        with self._db_lock:
            if self._closed:
                return {}
            rows = self._conn.execute(
                "SELECT app_key, app_name, SUM(rx_bytes), SUM(tx_bytes)"
                " FROM usage WHERE usage_date LIKE ?"
                " GROUP BY app_key",
                (prefix + "%",),
            ).fetchall()
            pending = self.get_pending_deltas()

        result = {r[0]: {"name": r[1], "rx": r[2], "tx": r[3]} for r in rows}
        for app_key, d in pending.items():
            if app_key in result:
                result[app_key]["rx"] += d["rx"]
                result[app_key]["tx"] += d["tx"]
                result[app_key]["name"] = d["name"]
            else:
                result[app_key] = {"name": d["name"], "rx": d["rx"], "tx": d["tx"]}
        return result

    # ------------------------------------------------------------------ Alerts & Known Apps DB
    def load_known_apps(self) -> set[str]:
        with self._db_lock:
            if self._closed:
                return set()
            rows = self._conn.execute("SELECT app_key FROM known_apps").fetchall()
            return {r[0] for r in rows}

    def mark_app_known(self, app_key: str, app_name: str):
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._db_lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute(
                    "INSERT OR IGNORE INTO known_apps (app_key, app_name, first_seen) VALUES (?, ?, ?)",
                    (app_key, app_name, now_iso),
                )

    def get_alert_settings(self) -> dict:
        defaults = {
            "enabled": True,
            "new_app": True,
            "toast": True,
            "quota_mb": 500,
        }
        with self._db_lock:
            if self._closed:
                return defaults
            rows = self._conn.execute("SELECT key, value FROM settings").fetchall()
        kv = {r[0]: r[1] for r in rows}
        try:
            quota = max(0, int(kv.get("alert_quota_mb", "500")))
        except ValueError:
            quota = 500
        return {
            "enabled": kv.get("alerts_enabled", "1") == "1",
            "new_app": kv.get("alert_new_app", "1") == "1",
            "toast": kv.get("alert_toast", "1") == "1",
            "quota_mb": quota,
        }

    def save_alert_settings(self, cfg: dict):
        pairs = [
            ("alerts_enabled", "1" if cfg.get("enabled", True) else "0"),
            ("alert_new_app", "1" if cfg.get("new_app", True) else "0"),
            ("alert_toast", "1" if cfg.get("toast", True) else "0"),
            ("alert_quota_mb", str(max(0, int(cfg.get("quota_mb", 500))))),
        ]
        with self._db_lock:
            if self._closed:
                return
            with self._conn:
                self._conn.executemany(
                    "INSERT INTO settings (key, value) VALUES (?, ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    pairs,
                )

    def log_alert(self, kind: str, app_key: str, app_name: str, message: str) -> dict:
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._db_lock:
            if self._closed:
                return {"created_at": now_iso, "kind": kind, "app_key": app_key, "app_name": app_name, "message": message}
            with self._conn:
                cur = self._conn.execute(
                    "INSERT INTO alert_log (created_at, kind, app_key, app_name, message)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (now_iso, kind, app_key, app_name, message),
                )
                alert_id = cur.lastrowid
                # Keep the most recent 200 alerts
                self._conn.execute(
                    "DELETE FROM alert_log WHERE id NOT IN ("
                    "  SELECT id FROM alert_log ORDER BY id DESC LIMIT 200"
                    ")"
                )
        return {
            "id": alert_id,
            "created_at": now_iso,
            "kind": kind,
            "app_key": app_key,
            "app_name": app_name,
            "message": message,
        }

    def get_alerts(self, limit: int = 100) -> list[dict]:
        with self._db_lock:
            if self._closed:
                return []
            rows = self._conn.execute(
                "SELECT id, created_at, kind, app_key, app_name, message"
                " FROM alert_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "kind": r[2],
                "app_key": r[3],
                "app_name": r[4],
                "message": r[5],
            }
            for r in rows
        ]

    def clear_alerts(self):
        with self._db_lock:
            if self._closed:
                return
            with self._conn:
                self._conn.execute("DELETE FROM alert_log")

    def close(self):
        self.flush()
        with self._db_lock:
            if not self._closed:
                self._closed = True
                try:
                    self._conn.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
#  Asynchronous Reverse-DNS Host Resolver (Zero UI / Sniffer Blocking)
# ---------------------------------------------------------------------------

_WELL_KNOWN_HOSTS = {
    "1.1.1.1": "one.one.one.one (Cloudflare DNS)",
    "1.0.0.1": "one.one.one.one (Cloudflare DNS)",
    "8.8.8.8": "dns.google",
    "8.8.4.4": "dns.google",
    "9.9.9.9": "dns.quad9.net",
    "162.159.192.1": "engage.cloudflareclient.com (WARP)",
    "162.159.193.1": "engage.cloudflareclient.com (WARP)",
}


class HostResolver:
    """Background reverse-DNS worker pool with bounded cache."""

    def __init__(self, workers: int = 4, max_cache: int = 4096):
        self._cache: dict[str, str] = dict(_WELL_KNOWN_HOSTS)
        self._pending: set[str] = set()
        self._lock = threading.Lock()
        self._queue: queue.Queue[str | None] = queue.Queue(maxsize=512)
        self._max_cache = max_cache
        self._running = True
        for i in range(workers):
            threading.Thread(
                target=self._worker, daemon=True, name=f"PyWireDNS-{i}"
            ).start()

    def resolve_async(self, ip: str) -> str:
        """Return cached hostname immediately or queue a background lookup."""
        if not ip:
            return ""
        with self._lock:
            cached = self._cache.get(ip)
            if cached is not None:
                return cached

        # Fast-path local/multicast/link-local IPs to avoid slow Windows NetBIOS timeouts
        local_label = self._classify_local(ip)
        if local_label:
            with self._lock:
                self._cache[ip] = local_label
            return local_label

        with self._lock:
            if ip not in self._pending and self._running:
                self._pending.add(ip)
                try:
                    self._queue.put_nowait(ip)
                except queue.Full:
                    self._pending.discard(ip)
        return "Resolving…"

    def _classify_local(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_multicast:
                return "Multicast"
            if addr.is_link_local:
                return "Link-Local"
            if addr.is_private:
                return "Local Network"
        except ValueError:
            pass
        return ""

    def _classify_fallback(self, ip: str) -> str:
        return self._classify_local(ip) or "—"

    def _worker(self):
        while self._running:
            try:
                ip = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if ip is None:
                break
            hostname = ""
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                hostname = host if host and host != ip else self._classify_fallback(ip)
            except Exception:
                hostname = self._classify_fallback(ip)

            with self._lock:
                if len(self._cache) >= self._max_cache:
                    # Evict oldest quarter of non-well-known entries
                    evict = [k for k in list(self._cache.keys())[: self._max_cache // 4] if k not in _WELL_KNOWN_HOSTS]
                    for k in evict:
                        self._cache.pop(k, None)
                self._cache[ip] = hostname
                self._pending.discard(ip)

    def stop(self):
        self._running = False
        for _ in range(8):
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                break


# ---------------------------------------------------------------------------
#  High-Frequency WARP-Safe Network Monitor Engine
# ---------------------------------------------------------------------------

SAMPLE_HZ = 5                    # 5 samples/sec (every 200ms)
SAMPLE_INTERVAL_MS = 200         # 200ms per sample bucket
ROLLING_BUCKETS = SAMPLE_HZ      # 5 buckets = exact rolling 1.0-second rate


class NetworkMonitorEngine:
    """
    Passive packet sniffer (Flag.SNIFF) and process mapper that strictly excludes
    127.0.0.1 loopback so Cloudflare WARP stays unaffected.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.running = False
        self._divert_handle = None

        # Atomically swapped reference for lock-free lookups in packet loop
        self.port_to_proc: dict[tuple[str, int], tuple[int, str, str]] = {}
        # Grace cache keeps recently-closed sockets mapped for 2.5s for trailing packets
        self._port_grace: dict[tuple[str, int], tuple[float, int, str, str]] = {}
        # PID cache keyed by pid -> (create_time, name, exe) to prevent PID reuse bugs
        self.pid_cache: dict[int, tuple[float, str, str]] = {}

        # app_key -> stats dict
        self.app_stats: dict[str, dict] = {}
        # app_key -> {(remote_ip, proto, remote_port): {ip, proto, port, rx, tx, last_seen}}
        self.app_hosts: dict[str, dict[tuple[str, str, int], dict]] = {}
        # app_key -> exact Windows Firewall rule name
        self.blocked_rules: dict[str, str] = {}
        self.error_message: str | None = None

        # Persistent usage database & async reverse-DNS resolver
        self.usage_db = UsageDB()
        self.host_resolver = HostResolver()
        self._known_apps: set[str] = self.usage_db.load_known_apps()
        self._newly_seen_apps: list[tuple[str, str, str]] = []
        self._stop_event = threading.Event()

    @property
    def blocked_apps(self) -> set[str]:
        with self.lock:
            return set(self.blocked_rules.keys())

    def start(self):
        self.running = True
        self._stop_event.clear()
        threading.Thread(target=self._refresh_sockets_loop, daemon=True, name="PyWireSockets").start()
        threading.Thread(target=self._sniff_packets_loop, daemon=True, name="PyWireSniffer").start()
        threading.Thread(target=self._flush_db_loop, daemon=True, name="PyWireDBFlush").start()

    def stop(self):
        self.running = False
        self._stop_event.set()
        handle = self._divert_handle
        if handle is not None:
            try:
                if handle.is_open:
                    handle.close()
            except Exception:
                pass
        # Drain any remaining unsampled interval bytes into DB before closing
        self._drain_intervals_to_db()
        self.host_resolver.stop()
        self.usage_db.close()

    def _get_proc_info(self, pid: int) -> tuple[str, str]:
        if pid == 0:
            return ("System Idle / Kernel", "")
        cached = self.pid_cache.get(pid)
        try:
            proc = psutil.Process(pid)
            ctime = proc.create_time()
            if cached and cached[0] == ctime:
                return (cached[1], cached[2])
            name = proc.name()
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.ZombieProcess):
                exe = ""
            self.pid_cache[pid] = (ctime, name, exe)
            return (name, exe)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            if cached:
                return (cached[1], cached[2])
            return (f"PID {pid}", "")

    def _refresh_sockets_loop(self):
        """Maps active TCP/UDP local ports to process names every 0.5s with 2.5s grace."""
        while self.running:
            now = time.monotonic()
            new_map: dict[tuple[str, int], tuple[int, str, str]] = {}
            seen_pids: set[int] = set()
            try:
                for conn in psutil.net_connections(kind="inet"):
                    if not conn.laddr or conn.pid is None:
                        continue
                    seen_pids.add(conn.pid)
                    proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                    name, exe = self._get_proc_info(conn.pid)
                    entry = (conn.pid, name, exe)
                    key = (proto, conn.laddr.port)
                    new_map[key] = entry
                    self._port_grace[key] = (now + 2.5, conn.pid, name, exe)

                # Merge unexpired grace entries for trailing FIN/ACK attribution
                expired_keys = []
                for key, (exp, pid, name, exe) in self._port_grace.items():
                    if key not in new_map:
                        if now < exp:
                            new_map[key] = (pid, name, exe)
                        else:
                            expired_keys.append(key)
                for key in expired_keys:
                    del self._port_grace[key]

                # Evict dead PIDs from pid_cache to prevent stale reuse & memory leak
                if len(self.pid_cache) > len(seen_pids) + 64:
                    for stale_pid in [p for p in self.pid_cache if p not in seen_pids]:
                        if not psutil.pid_exists(stale_pid):
                            del self.pid_cache[stale_pid]

                # Atomic dict reference swap (lock-free read in sniffer thread)
                self.port_to_proc = new_map
            except Exception:
                pass
            self._stop_event.wait(0.5)

    def _sniff_packets_loop(self):
        """
        Captures read-only packet copies (Flag.SNIFF) while strictly excluding
        loopback traffic so Cloudflare WARP's local DNS proxy is never touched.
        """
        win_filter = "not loopback and (tcp or udp)"
        try:
            with pydivert.WinDivert(win_filter, flags=pydivert.Flag.SNIFF) as w:
                self._divert_handle = w
                for packet in w:
                    if not self.running:
                        break

                    pkt_len = len(packet.raw)
                    if pkt_len == 0:
                        continue

                    if packet.tcp is not None:
                        proto = "TCP"
                    elif packet.udp is not None:
                        proto = "UDP"
                    else:
                        continue

                    is_out = packet.is_outbound
                    local_port = packet.src_port if is_out else packet.dst_port
                    remote_ip = (packet.dst_addr if is_out else packet.src_addr) or ""
                    remote_port = (packet.dst_port if is_out else packet.src_port) or 0

                    # Lock-free atomic dict lookup
                    proc_info = self.port_to_proc.get((proto, local_port))
                    if proc_info:
                        _, app_name, exe_path = proc_info
                    else:
                        app_name, exe_path = ("System / Other", "")

                    app_key = exe_path if exe_path else app_name
                    now_mono = time.monotonic()

                    with self.lock:
                        st = self.app_stats.get(app_key)
                        if st is None:
                            st = {
                                "name": app_name,
                                "exe": exe_path,
                                "rx_total": 0,
                                "tx_total": 0,
                                "rx_interval": 0,
                                "tx_interval": 0,
                                "rx_buckets": deque([0] * ROLLING_BUCKETS, maxlen=ROLLING_BUCKETS),
                                "tx_buckets": deque([0] * ROLLING_BUCKETS, maxlen=ROLLING_BUCKETS),
                            }
                            self.app_stats[app_key] = st

                        if is_out:
                            st["tx_total"] += pkt_len
                            st["tx_interval"] += pkt_len
                        else:
                            st["rx_total"] += pkt_len
                            st["rx_interval"] += pkt_len

                        # Track remote endpoint host/IP per app (bounded to 150 entries)
                        if remote_ip:
                            hosts = self.app_hosts.get(app_key)
                            if hosts is None:
                                hosts = {}
                                self.app_hosts[app_key] = hosts
                            ep_key = (remote_ip, proto, remote_port)
                            ep = hosts.get(ep_key)
                            if ep is None:
                                if len(hosts) >= 150:
                                    oldest = sorted(hosts.items(), key=lambda kv: kv[1]["last_seen"])[:30]
                                    for ok_key, _ in oldest:
                                        hosts.pop(ok_key, None)
                                ep = {
                                    "ip": remote_ip,
                                    "proto": proto,
                                    "port": remote_port,
                                    "rx": 0,
                                    "tx": 0,
                                    "last_seen": now_mono,
                                }
                                hosts[ep_key] = ep
                            else:
                                ep["last_seen"] = now_mono
                            if is_out:
                                ep["tx"] += pkt_len
                            else:
                                ep["rx"] += pkt_len

                        # Detect brand-new apps for first-connection alerts
                        if (
                            app_key not in self._known_apps
                            and app_name != "System / Other"
                            and not app_name.startswith("PID ")
                        ):
                            self._known_apps.add(app_key)
                            self._newly_seen_apps.append((app_key, app_name, exe_path))

        except Exception as exc:
            if self.running:
                self.error_message = str(exc)
        finally:
            self._divert_handle = None

    def _flush_db_loop(self):
        """Flush in-memory usage deltas to SQLite every 5 seconds."""
        while self.running:
            self._stop_event.wait(5.0)
            if not self.running:
                break
            try:
                self.usage_db.flush()
            except Exception:
                pass

    def _drain_intervals_to_db(self):
        """Push any remaining interval bytes into the DB buffer (used on shutdown)."""
        batch: list[tuple[str, str, int, int]] = []
        with self.lock:
            for app_key, data in self.app_stats.items():
                rx_i = data["rx_interval"]
                tx_i = data["tx_interval"]
                if rx_i or tx_i:
                    batch.append((app_key, data["name"], rx_i, tx_i))
                    data["rx_interval"] = 0
                    data["tx_interval"] = 0
        if batch:
            self.usage_db.accumulate_batch(batch)

    def sample_interval(self) -> tuple[list[dict], int, int]:
        """
        Called every 200ms (5 Hz).
        - Drains per-app 200ms counters into 5-bucket rolling 1-second windows.
        - Batches deltas into UsageDB in a single lock acquisition.
        - Returns (session_rows, total_rx_per_sec, total_tx_per_sec).
        """
        total_rx_sec = 0
        total_tx_sec = 0
        rows: list[dict] = []
        db_batch: list[tuple[str, str, int, int]] = []

        with self.lock:
            blocked_keys = set(self.blocked_rules.keys())
            for app_key, data in self.app_stats.items():
                rx_i = data["rx_interval"]
                tx_i = data["tx_interval"]
                data["rx_interval"] = 0
                data["tx_interval"] = 0

                if rx_i or tx_i:
                    db_batch.append((app_key, data["name"], rx_i, tx_i))

                data["rx_buckets"].append(rx_i)
                data["tx_buckets"].append(tx_i)

                rx_sec = sum(data["rx_buckets"])
                tx_sec = sum(data["tx_buckets"])
                total_rx_sec += rx_sec
                total_tx_sec += tx_sec

                rows.append(
                    {
                        "key": app_key,
                        "name": data["name"],
                        "exe": data["exe"],
                        "rx_sec": rx_sec,
                        "tx_sec": tx_sec,
                        "rx_total": data["rx_total"],
                        "tx_total": data["tx_total"],
                        "blocked": app_key in blocked_keys,
                    }
                )

        if db_batch:
            self.usage_db.accumulate_batch(db_batch)

        return rows, total_rx_sec, total_tx_sec

    def pop_new_apps(self) -> list[tuple[str, str, str]]:
        """Atomically drain newly discovered apps since the last poll."""
        with self.lock:
            if not self._newly_seen_apps:
                return []
            items = self._newly_seen_apps
            self._newly_seen_apps = []
            return items

    def get_app_hosts(self, app_key: str) -> list[dict]:
        """Return remote hostnames/IPs, ports, protocols, and traffic for an app."""
        now_mono = time.monotonic()
        with self.lock:
            hosts = self.app_hosts.get(app_key)
            if not hosts:
                return []
            snapshot = [dict(ep) for ep in hosts.values()]

        results = []
        for ep in snapshot:
            ip = ep["ip"]
            ep["hostname"] = self.host_resolver.resolve_async(ip)
            ep["total"] = ep["rx"] + ep["tx"]
            ep["age_sec"] = max(0.0, now_mono - ep["last_seen"])
            results.append(ep)

        results.sort(key=lambda e: (e["total"], -e["age_sec"]), reverse=True)
        return results

    def toggle_firewall_block(self, app_key: str, app_name: str, exe_path: str) -> tuple[bool, str]:
        """Blocks or unblocks an app using native Windows Defender Firewall rules."""
        if app_name.lower() in PROTECTED_EXES:
            return False, f"Protected system/WARP service ({app_name}) cannot be blocked."

        if not exe_path or not os.path.exists(exe_path):
            return False, f"No valid executable path found for {app_name}."

        creation_flags = subprocess.CREATE_NO_WINDOW

        with self.lock:
            existing_rule = self.blocked_rules.get(app_key)

        if existing_rule:
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={existing_rule}"]
            subprocess.run(cmd, capture_output=True, text=True, creationflags=creation_flags)
            with self.lock:
                self.blocked_rules.pop(app_key, None)
            return True, f"Unblocked {app_name}"

        rule_name = f"PyWire_Block_{app_name}"
        del_cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
        subprocess.run(del_cmd, capture_output=True, text=True, creationflags=creation_flags)

        add_cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            f"program={exe_path}",
            "enable=yes",
        ]
        res = subprocess.run(add_cmd, capture_output=True, text=True, creationflags=creation_flags)
        if res.returncode == 0:
            with self.lock:
                self.blocked_rules[app_key] = rule_name
            return True, f"Blocked {app_name}"
        return False, f"Firewall error: {res.stderr.strip() or res.stdout.strip()}"

    def clear_all_blocks(self):
        creation_flags = subprocess.CREATE_NO_WINDOW
        with self.lock:
            rules = list(self.blocked_rules.items())
            self.blocked_rules.clear()
        for _, rule_name in rules:
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
            subprocess.run(cmd, capture_output=True, text=True, creationflags=creation_flags)


# ---------------------------------------------------------------------------
#  GlassWire-Style Obsidian Color Palette
# ---------------------------------------------------------------------------

C_BG = "#0D1117"
C_SURFACE = "#131922"
C_SURFACE_ALT = "#10151D"
C_SURFACE_HOVER = "#1A2230"
C_SURFACE_SELECTED = "#17273A"
C_BORDER = "#212A36"
C_GRAPH_BG = "#0A0E14"
C_GRID = "#17202B"

C_CYAN = "#00D4FF"
C_CYAN_GLOW = "#006980"
C_CYAN_FILL = "#0D2B3A"

C_CORAL = "#FF6B4A"
C_CORAL_GLOW = "#803425"
C_CORAL_FILL = "#311B18"

C_GREEN = "#2ECC71"
C_RED = "#E74C3C"
C_AMBER = "#F1C40F"
C_TEXT = "#E6EDF3"
C_MUTED = "#8B949E"
C_DIM = "#484F58"


# ---------------------------------------------------------------------------
#  Silky 60 FPS GlassWire-Style Live Bandwidth Graph
# ---------------------------------------------------------------------------

class GlassWireGraph(ctk.CTkFrame):
    """
    Smooth 60 FPS scrolling area graph using persistent Tkinter Canvas items
    updated in-place via canvas.coords() — zero object churn, sub-pixel gliding,
    exponential Y-axis scaling, and interactive hover crosshair inspection.
    """

    HISTORY_SECONDS = 60
    NUM_POINTS = HISTORY_SECONDS * SAMPLE_HZ + 2  # +2 for seamless left-edge gliding

    def __init__(self, master, **kwargs):
        super().__init__(
            master,
            fg_color=C_SURFACE,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
            **kwargs,
        )

        self.rx_samples = deque([0.0] * self.NUM_POINTS, maxlen=self.NUM_POINTS)
        self.tx_samples = deque([0.0] * self.NUM_POINTS, maxlen=self.NUM_POINTS)

        self._last_sample_ts = time.monotonic()
        self._display_peak = 16384.0  # Starts at 16 KB/s, smoothly eases
        self._paused = False
        self._hover_x: float | None = None
        self._hover_y: float | None = None

        # Top overlay bar inside graph card
        top_bar = tk.Frame(self, bg=C_SURFACE)
        top_bar.pack(fill="x", padx=12, pady=(8, 2))

        tk.Label(
            top_bar,
            text="LIVE TRAFFIC TIMELINE",
            bg=C_SURFACE,
            fg=C_MUTED,
            font=("Segoe UI Semibold", 9),
        ).pack(side="left")

        # Legend pills
        tk.Label(
            top_bar,
            text="● Download",
            bg=C_SURFACE,
            fg=C_CYAN,
            font=("Segoe UI Semibold", 9),
        ).pack(side="left", padx=(16, 8))

        tk.Label(
            top_bar,
            text="● Upload",
            bg=C_SURFACE,
            fg=C_CORAL,
            font=("Segoe UI Semibold", 9),
        ).pack(side="left", padx=(0, 12))

        self._hover_hint = tk.Label(
            top_bar,
            text="Hover graph to inspect",
            bg=C_SURFACE,
            fg=C_DIM,
            font=("Segoe UI", 8),
        )
        self._hover_hint.pack(side="left", padx=(4, 0))

        self._pause_btn = tk.Label(
            top_bar,
            text="⏸ Pause",
            bg="#1C2533",
            fg=C_TEXT,
            font=("Segoe UI Semibold", 8),
            padx=10,
            pady=2,
            cursor="hand2",
        )
        self._pause_btn.pack(side="right")
        self._pause_btn.bind("<Button-1>", self._toggle_pause)
        self._pause_btn.bind("<Enter>", lambda e: self._pause_btn.configure(bg="#263345"))
        self._pause_btn.bind("<Leave>", lambda e: self._pause_btn.configure(bg="#1C2533"))

        self._peak_lbl = tk.Label(
            top_bar,
            text="Scale: 16.0 KB/s",
            bg=C_SURFACE,
            fg=C_MUTED,
            font=("Segoe UI", 9),
        )
        self._peak_lbl.pack(side="right", padx=(0, 12))

        # Main graph canvas
        self.canvas = tk.Canvas(
            self,
            height=175,
            bg=C_GRAPH_BG,
            highlightthickness=0,
            bd=0,
        )
        self.canvas.pack(fill="x", padx=10, pady=(4, 10))

        self.canvas.bind("<Motion>", self._on_mouse_move)
        self.canvas.bind("<Leave>", self._on_mouse_leave)
        self.canvas.bind("<Configure>", self._on_resize)

        self._canvas_w = 900
        self._canvas_h = 175
        self._pad_left = 8
        self._pad_right = 66
        self._pad_top = 12
        self._pad_bottom = 22

        self._init_canvas_items()

    def _init_canvas_items(self):
        c = self.canvas

        # Horizontal & vertical grid lines
        self._h_grid = [
            c.create_line(0, 0, 0, 0, fill=C_GRID, dash=(2, 4))
            for _ in range(4)
        ]
        self._v_grid = [
            c.create_line(0, 0, 0, 0, fill="#121923")
            for _ in range(5)
        ]

        # Y-axis labels (right edge)
        self._y_labels = [
            c.create_text(0, 0, anchor="e", text="", fill=C_DIM, font=("Segoe UI", 8))
            for _ in range(4)
        ]

        # X-axis time labels (bottom)
        self._x_labels = [
            c.create_text(0, 0, anchor="n", text=txt, fill=C_DIM, font=("Segoe UI", 8))
            for txt in ("-60s", "-45s", "-30s", "-15s", "Now")
        ]

        # Area fill polygons (drawn first so both curves stay readable)
        self._rx_poly = c.create_polygon(0, 0, 0, 0, 0, 0, fill=C_CYAN_FILL, outline="", smooth=True, splinesteps=10)
        self._tx_poly = c.create_polygon(0, 0, 0, 0, 0, 0, fill=C_CORAL_FILL, outline="", smooth=True, splinesteps=10)

        # Glow + crisp top strokes
        self._rx_glow = c.create_line(0, 0, 0, 0, fill=C_CYAN_GLOW, width=4.5, smooth=True, splinesteps=10)
        self._tx_glow = c.create_line(0, 0, 0, 0, fill=C_CORAL_GLOW, width=4.0, smooth=True, splinesteps=10)
        self._rx_line = c.create_line(0, 0, 0, 0, fill=C_CYAN, width=2.0, smooth=True, splinesteps=10)
        self._tx_line = c.create_line(0, 0, 0, 0, fill=C_CORAL, width=1.8, smooth=True, splinesteps=10)

        # Live edge glowing dots
        self._rx_halo = c.create_oval(0, 0, 0, 0, fill="", outline=C_CYAN_GLOW, width=2)
        self._rx_dot = c.create_oval(0, 0, 0, 0, fill=C_CYAN, outline="#FFFFFF", width=1)
        self._tx_halo = c.create_oval(0, 0, 0, 0, fill="", outline=C_CORAL_GLOW, width=2)
        self._tx_dot = c.create_oval(0, 0, 0, 0, fill=C_CORAL, outline="#FFFFFF", width=1)

        # Baseline
        self._baseline = c.create_line(0, 0, 0, 0, fill="#222D3D", width=1)

        # Interactive hover crosshair & tooltip items (initially hidden)
        self._hover_vline = c.create_line(0, 0, 0, 0, fill="#3B4D66", width=1, dash=(3, 3), state="hidden")
        self._hover_rx_pt = c.create_oval(0, 0, 0, 0, fill=C_CYAN, outline="#FFFFFF", width=1.5, state="hidden")
        self._hover_tx_pt = c.create_oval(0, 0, 0, 0, fill=C_CORAL, outline="#FFFFFF", width=1.5, state="hidden")
        self._tip_bg = c.create_rectangle(0, 0, 0, 0, fill="#161D29", outline="#304057", width=1, state="hidden")
        self._tip_time = c.create_text(0, 0, anchor="nw", text="", fill=C_MUTED, font=("Segoe UI Semibold", 8), state="hidden")
        self._tip_rx = c.create_text(0, 0, anchor="nw", text="", fill=C_CYAN, font=("Segoe UI Semibold", 9), state="hidden")
        self._tip_tx = c.create_text(0, 0, anchor="nw", text="", fill=C_CORAL, font=("Segoe UI Semibold", 9), state="hidden")

        self._layout_static_grid()

    def _on_resize(self, event):
        if event.width > 40 and event.height > 40:
            self._canvas_w = event.width
            self._canvas_h = event.height
            self._layout_static_grid()

    def _layout_static_grid(self):
        c = self.canvas
        x0 = self._pad_left
        x1 = max(x0 + 20, self._canvas_w - self._pad_right)
        y0 = self._pad_top
        y1 = max(y0 + 20, self._canvas_h - self._pad_bottom)
        plot_h = y1 - y0
        plot_w = x1 - x0

        c.coords(self._baseline, x0, y1, x1, y1)

        for i in range(4):
            frac = i / 3.0  # 0 (top), 1/3, 2/3, 1 (bottom)
            y = y0 + frac * plot_h
            c.coords(self._h_grid[i], x0, y, x1, y)
            c.coords(self._y_labels[i], self._canvas_w - 6, y)

        for i in range(5):
            x = x0 + (i / 4.0) * plot_w
            c.coords(self._v_grid[i], x, y0, x, y1)
            c.coords(self._x_labels[i], x if i < 4 else x - 6, y1 + 5)

    def _toggle_pause(self, _event=None):
        self._paused = not self._paused
        if self._paused:
            self._pause_btn.configure(text="▶ Resume", fg=C_AMBER)
            self._hover_hint.configure(text="Graph paused (sniffing continues)")
        else:
            self._pause_btn.configure(text="⏸ Pause", fg=C_TEXT)
            self._hover_hint.configure(text="Hover graph to inspect")
            self._last_sample_ts = time.monotonic()

    def _on_mouse_move(self, event):
        self._hover_x = float(event.x)
        self._hover_y = float(event.y)

    def _on_mouse_leave(self, _event):
        self._hover_x = None
        self._hover_y = None
        c = self.canvas
        for item in (
            self._hover_vline, self._hover_rx_pt, self._hover_tx_pt,
            self._tip_bg, self._tip_time, self._tip_rx, self._tip_tx
        ):
            c.itemconfigure(item, state="hidden")

    def push_sample(self, rx_rate: float, tx_rate: float):
        """Append a fresh 200ms rolling speed sample."""
        if self._paused:
            return
        self.rx_samples.append(float(rx_rate))
        self.tx_samples.append(float(tx_rate))
        self._last_sample_ts = time.monotonic()

    def render_frame(self):
        """Render a single 60 FPS frame with sub-pixel horizontal gliding & eased scaling."""
        c = self.canvas
        x0 = self._pad_left
        x1 = max(x0 + 20, self._canvas_w - self._pad_right)
        y0 = self._pad_top
        y1 = max(y0 + 20, self._canvas_h - self._pad_bottom)
        plot_w = x1 - x0
        plot_h = y1 - y0
        if plot_w <= 20 or plot_h <= 20:
            return

        rx_list = list(self.rx_samples)
        tx_list = list(self.tx_samples)
        n = len(rx_list)
        if n < 3:
            return

        # Smooth exponential Y-axis scaling (GlassWire-style fluid zoom)
        raw_peak = max(max(rx_list), max(tx_list), 8192.0)  # min 8 KB/s
        target_peak = raw_peak * 1.18
        if abs(target_peak - self._display_peak) > 1.0:
            # Rise slightly faster than decay so spikes never clip
            alpha = 0.22 if target_peak > self._display_peak else 0.09
            self._display_peak += (target_peak - self._display_peak) * alpha
        peak = max(self._display_peak, 8192.0)

        # Update Y-axis labels cleanly
        peak_text = f"Scale: {format_rate(peak)}"
        if self._peak_lbl.cget("text") != peak_text:
            self._peak_lbl.configure(text=peak_text)
        c.itemconfigure(self._y_labels[0], text=format_rate(peak))
        c.itemconfigure(self._y_labels[1], text=format_rate(peak * 2.0 / 3.0))
        c.itemconfigure(self._y_labels[2], text=format_rate(peak / 3.0))
        c.itemconfigure(self._y_labels[3], text="0 B/s")

        # Sub-pixel horizontal scroll fraction [0.0 .. 1.0] between 200ms samples
        if self._paused:
            frac = 1.0
        else:
            elapsed_ms = (time.monotonic() - self._last_sample_ts) * 1000.0
            frac = min(1.0, max(0.0, elapsed_ms / SAMPLE_INTERVAL_MS))

        visible_spans = self.HISTORY_SECONDS * SAMPLE_HZ  # 300 spans across plot_w
        step_x = plot_w / visible_spans
        # Decimate visually to ~100 spline control points across plot width for silky speed
        stride = max(1, visible_spans // 100)  # stride = 3 -> ~100 points!

        def build_curve(series):
            pts = []
            # Shift left smoothly by frac * step_x
            # Index (n - 1) is the newest sample; interpolate its arrival smoothly
            last_val = series[-1]
            prev_val = series[-2]
            interp_newest = prev_val + (last_val - prev_val) * frac

            # Build from index 0 to n-2 with stride, shifting left by frac * step_x
            # Rightmost anchor sits at x1 with value interp_newest
            for idx in range(0, n - 1, stride):
                steps_from_right = (n - 2 - idx) + frac
                x = x1 - steps_from_right * step_x
                if x < x0 - step_x * stride:
                    continue
                if x < x0:
                    x = x0
                val = series[idx]
                ratio = min(1.0, max(0.0, val / peak))
                y = y1 - ratio * (plot_h - 4)
                pts.append(x)
                pts.append(y)

            # Append live right edge
            end_ratio = min(1.0, max(0.0, interp_newest / peak))
            end_y = y1 - end_ratio * (plot_h - 4)
            pts.append(x1)
            pts.append(end_y)
            return pts, end_y

        rx_pts, rx_end_y = build_curve(rx_list)
        tx_pts, tx_end_y = build_curve(tx_list)

        if len(rx_pts) >= 4:
            # Sharp baseline corners via duplicated bottom anchor vertices
            rx_poly_pts = [rx_pts[0], y1, rx_pts[0], y1] + rx_pts + [x1, y1, x1, y1]
            tx_poly_pts = [tx_pts[0], y1, tx_pts[0], y1] + tx_pts + [x1, y1, x1, y1]

            c.coords(self._rx_poly, *rx_poly_pts)
            c.coords(self._tx_poly, *tx_poly_pts)
            c.coords(self._rx_glow, *rx_pts)
            c.coords(self._tx_glow, *tx_pts)
            c.coords(self._rx_line, *rx_pts)
            c.coords(self._tx_line, *tx_pts)

            # Live right-edge dots
            c.coords(self._rx_halo, x1 - 5.5, rx_end_y - 5.5, x1 + 5.5, rx_end_y + 5.5)
            c.coords(self._rx_dot, x1 - 3, rx_end_y - 3, x1 + 3, rx_end_y + 3)
            c.coords(self._tx_halo, x1 - 5.0, tx_end_y - 5.0, x1 + 5.0, tx_end_y + 5.0)
            c.coords(self._tx_dot, x1 - 2.8, tx_end_y - 2.8, x1 + 2.8, tx_end_y + 2.8)

        # Update interactive hover crosshair if mouse is over plot
        if self._hover_x is not None and x0 <= self._hover_x <= x1:
            hx = self._hover_x
            # Map cursor X back to sample index
            dist_from_right = (x1 - hx) / step_x
            secs_ago = dist_from_right / SAMPLE_HZ
            f_idx = (n - 1) - dist_from_right
            idx_lo = max(0, min(n - 1, int(math.floor(f_idx))))
            idx_hi = max(0, min(n - 1, idx_lo + 1))
            t = max(0.0, min(1.0, f_idx - idx_lo))

            h_rx = rx_list[idx_lo] + (rx_list[idx_hi] - rx_list[idx_lo]) * t
            h_tx = tx_list[idx_lo] + (tx_list[idx_hi] - tx_list[idx_lo]) * t

            hy_rx = y1 - min(1.0, max(0.0, h_rx / peak)) * (plot_h - 4)
            hy_tx = y1 - min(1.0, max(0.0, h_tx / peak)) * (plot_h - 4)

            c.coords(self._hover_vline, hx, y0, hx, y1)
            c.coords(self._hover_rx_pt, hx - 4, hy_rx - 4, hx + 4, hy_rx + 4)
            c.coords(self._hover_tx_pt, hx - 4, hy_tx - 4, hx + 4, hy_tx + 4)

            time_str = "Live" if secs_ago < 0.35 else f"-{secs_ago:.1f}s ago"
            rx_str = f"▼ {format_rate(h_rx)}"
            tx_str = f"▲ {format_rate(h_tx)}"

            tip_w = 136
            tip_h = 56
            tx_pos = hx + 12 if (hx + 12 + tip_w < x1) else hx - 12 - tip_w
            ty_pos = y0 + 6

            c.coords(self._tip_bg, tx_pos, ty_pos, tx_pos + tip_w, ty_pos + tip_h)
            c.coords(self._tip_time, tx_pos + 10, ty_pos + 6)
            c.coords(self._tip_rx, tx_pos + 10, ty_pos + 21)
            c.coords(self._tip_tx, tx_pos + 10, ty_pos + 37)

            c.itemconfigure(self._tip_time, text=time_str)
            c.itemconfigure(self._tip_rx, text=rx_str)
            c.itemconfigure(self._tip_tx, text=tx_str)

            for item in (
                self._hover_vline, self._hover_rx_pt, self._hover_tx_pt,
                self._tip_bg, self._tip_time, self._tip_rx, self._tip_tx
            ):
                c.itemconfigure(item, state="normal")
        elif self._hover_x is not None:
            for item in (
                self._hover_vline, self._hover_rx_pt, self._hover_tx_pt,
                self._tip_bg, self._tip_time, self._tip_rx, self._tip_tx
            ):
                c.itemconfigure(item, state="hidden")


# ---------------------------------------------------------------------------
#  Ultra-Fast Recycled Row Slot (Zero CustomTkinter Repaint Lag)
# ---------------------------------------------------------------------------

class AppRowSlot:
    """
    Lightweight, reusable row widget for the app list.
    Diff-caches every visual property so unchanged cells do ZERO Tk redraws.
    Includes a GlassWire-style dual-color mini bandwidth bar and instant hover effects.
    """

    def __init__(self, parent, row_idx: int, on_block_click, on_row_select, on_scroll):
        self._on_block_click = on_block_click
        self._on_row_select = on_row_select
        self._base_bg = C_SURFACE if row_idx % 2 == 0 else C_SURFACE_ALT
        self._bg = self._base_bg
        self._selected = False
        self._hovered = False
        self._visible = False
        self._cache: tuple | None = None
        self._current_item: tuple[str, str, str] | None = None  # (key, name, exe)
        self._btn_enabled = True

        self.frame = tk.Frame(parent, bg=self._base_bg, height=42)
        self.frame.grid_propagate(False)
        self.frame.grid_columnconfigure(1, weight=3, minsize=220)
        self.frame.grid_columnconfigure(2, weight=1, minsize=95)
        self.frame.grid_columnconfigure(3, weight=1, minsize=95)
        self.frame.grid_columnconfigure(4, weight=1, minsize=125)
        self.frame.grid_columnconfigure(5, weight=0, minsize=102)

        # Left status accent stripe
        self.accent = tk.Frame(self.frame, bg=C_BORDER, width=3, height=34)
        self.accent.grid(row=0, column=0, padx=(4, 8), pady=4, sticky="ns")

        # App Name + Path subtitle container
        self.name_box = tk.Frame(self.frame, bg=self._base_bg)
        self.name_box.grid(row=0, column=1, padx=(0, 8), pady=3, sticky="ew")

        self.name_lbl = tk.Label(
            self.name_box,
            text="",
            bg=self._base_bg,
            fg=C_TEXT,
            font=("Segoe UI Semibold", 10),
            anchor="w",
            cursor="hand2",
        )
        self.name_lbl.pack(fill="x", anchor="w")

        self.sub_lbl = tk.Label(
            self.name_box,
            text="",
            bg=self._base_bg,
            fg=C_DIM,
            font=("Segoe UI", 8),
            anchor="w",
            cursor="hand2",
        )
        self.sub_lbl.pack(fill="x", anchor="w")

        # Download column
        self.rx_lbl = tk.Label(
            self.frame,
            text="",
            bg=self._base_bg,
            fg=C_CYAN,
            font=("Segoe UI Semibold", 9),
            anchor="e",
        )
        self.rx_lbl.grid(row=0, column=2, padx=8, sticky="e")

        # Upload column
        self.tx_lbl = tk.Label(
            self.frame,
            text="",
            bg=self._base_bg,
            fg=C_CORAL,
            font=("Segoe UI Semibold", 9),
            anchor="e",
        )
        self.tx_lbl.grid(row=0, column=3, padx=8, sticky="e")

        # Total Usage + Mini GlassWire proportion bar
        self.tot_box = tk.Frame(self.frame, bg=self._base_bg)
        self.tot_box.grid(row=0, column=4, padx=8, sticky="e")

        self.tot_lbl = tk.Label(
            self.tot_box,
            text="",
            bg=self._base_bg,
            fg=C_TEXT,
            font=("Segoe UI Semibold", 9),
            anchor="e",
        )
        self.tot_lbl.pack(fill="x", anchor="e")

        self.bar_canvas = tk.Canvas(
            self.tot_box,
            width=104,
            height=5,
            bg="#1B2330",
            highlightthickness=0,
            bd=0,
        )
        self.bar_canvas.pack(anchor="e", pady=(2, 0))
        self._bar_rx = self.bar_canvas.create_rectangle(0, 0, 0, 5, fill=C_CYAN, outline="")
        self._bar_tx = self.bar_canvas.create_rectangle(0, 0, 0, 5, fill=C_CORAL, outline="")

        # Firewall pill button (lightweight tk.Label for zero CTk lag)
        self.btn = tk.Label(
            self.frame,
            text="Block",
            bg="#1D4E7A",
            fg="#FFFFFF",
            font=("Segoe UI Semibold", 9),
            width=10,
            pady=3,
            cursor="hand2",
        )
        self.btn.grid(row=0, column=5, padx=(6, 12), sticky="e")
        self.btn.bind("<Button-1>", self._handle_click)

        # Hover, Click-to-Inspect & MouseWheel bindings across all child widgets
        self._bg_widgets = (
            self.frame, self.name_box, self.name_lbl, self.sub_lbl,
            self.rx_lbl, self.tx_lbl, self.tot_box, self.tot_lbl,
        )
        for w in self._bg_widgets + (self.accent, self.bar_canvas):
            w.bind("<MouseWheel>", on_scroll)
            w.bind("<Enter>", self._on_enter)
            w.bind("<Leave>", self._on_leave)
            w.bind("<Button-1>", self._handle_select)

        self.btn.bind("<MouseWheel>", on_scroll)

        self._btn_bg = "#1D4E7A"
        self._btn_hover = "#2566A0"
        self.btn.bind("<Enter>", self._on_btn_enter)
        self.btn.bind("<Leave>", self._on_btn_leave)

    def _refresh_bg(self):
        if self._selected:
            target = C_SURFACE_SELECTED
        elif self._hovered:
            target = C_SURFACE_HOVER
        else:
            target = self._base_bg
        if self._bg == target:
            return
        self._bg = target
        for w in self._bg_widgets:
            w.configure(bg=target)

    def _on_enter(self, _e=None):
        self._hovered = True
        self._refresh_bg()

    def _on_leave(self, _e=None):
        self._hovered = False
        self._refresh_bg()

    def _on_btn_enter(self, _e=None):
        self._hovered = True
        self._refresh_bg()
        if self._btn_enabled:
            self.btn.configure(bg=self._btn_hover)

    def _on_btn_leave(self, _e=None):
        self._hovered = False
        self._refresh_bg()
        if self._btn_enabled:
            self.btn.configure(bg=self._btn_bg)

    def _handle_select(self, _e=None):
        if self._current_item and self._on_row_select:
            k, n, exe = self._current_item
            self._on_row_select(k, n, exe)

    def _handle_click(self, _e=None):
        if not self._btn_enabled or not self._current_item:
            return
        k, n, exe = self._current_item
        self._on_block_click(k, n, exe)

    def show(self, row_idx: int):
        if not self._visible:
            self.frame.grid(row=row_idx, column=0, sticky="ew", padx=2, pady=1)
            self._visible = True

    def hide(self):
        if self._visible:
            self.frame.grid_forget()
            self._visible = False
            self._cache = None

    def update_data(
        self,
        r: dict,
        is_session: bool,
        max_total: int,
        is_pending: bool,
        selected: bool = False,
    ):
        if self._selected != selected:
            self._selected = selected
            self._refresh_bg()

        key = r["key"]
        name = r["name"]
        exe = r.get("exe", "")
        self._current_item = (key, name, exe)

        # Shortened folder path subtitle
        if exe:
            folder = os.path.dirname(exe)
            sub = folder if len(folder) <= 46 else "…" + folder[-45:]
        else:
            sub = "Windows Kernel / System"

        rx_total = r["rx_total"]
        tx_total = r["tx_total"]
        total_bytes = rx_total + tx_total

        if is_session:
            rx_val = r.get("rx_sec", 0)
            tx_val = r.get("tx_sec", 0)
            rx_txt = format_rate(rx_val)
            tx_txt = format_rate(tx_val)
            is_active = (rx_val + tx_val) > 0
        else:
            rx_val = rx_total
            tx_val = tx_total
            rx_txt = format_bytes(rx_total)
            tx_txt = format_bytes(tx_total)
            is_active = r.get("rx_sec", 0) + r.get("tx_sec", 0) > 0

        rx_fg = C_CYAN if rx_val > 0 else C_DIM
        tx_fg = C_CORAL if tx_val > 0 else C_DIM
        tot_txt = format_bytes(total_bytes)

        # Proportion bar pixel widths (out of 104px)
        bar_w = 104
        if max_total > 0 and total_bytes > 0:
            total_px = max(2, int((total_bytes / max_total) * bar_w))
            rx_px = int((rx_total / total_bytes) * total_px)
            tx_px = total_px - rx_px
        else:
            rx_px = 0
            tx_px = 0

        # Button & accent state
        is_protected = name.lower() in PROTECTED_EXES
        is_blocked = r.get("blocked", False)

        if is_protected:
            btn_state = "protected"
            accent_col = C_GREEN
        elif is_pending:
            btn_state = "pending"
            accent_col = C_AMBER
        elif is_blocked:
            btn_state = "blocked"
            accent_col = C_RED
        else:
            btn_state = "normal"
            accent_col = C_CYAN if is_active else C_BORDER

        new_state = (
            name, sub, rx_txt, rx_fg, tx_txt, tx_fg, tot_txt,
            rx_px, tx_px, btn_state, accent_col
        )
        if new_state == self._cache:
            return
        old = self._cache
        self._cache = new_state

        if old is None or old[0] != name:
            self.name_lbl.configure(text=name)
        if old is None or old[1] != sub:
            self.sub_lbl.configure(text=sub)
        if old is None or old[2] != rx_txt or old[3] != rx_fg:
            self.rx_lbl.configure(text=rx_txt, fg=rx_fg)
        if old is None or old[4] != tx_txt or old[5] != tx_fg:
            self.tx_lbl.configure(text=tx_txt, fg=tx_fg)
        if old is None or old[6] != tot_txt:
            self.tot_lbl.configure(text=tot_txt)
        if old is None or old[7] != rx_px or old[8] != tx_px:
            self.bar_canvas.coords(self._bar_rx, 0, 0, rx_px, 5)
            self.bar_canvas.coords(self._bar_tx, rx_px, 0, rx_px + tx_px, 5)
        if old is None or old[10] != accent_col:
            self.accent.configure(bg=accent_col)
        if old is None or old[9] != btn_state:
            if btn_state == "protected":
                self._btn_enabled = False
                self._btn_bg = "#1A2E25"
                self._btn_hover = "#1A2E25"
                self.btn.configure(text="WARP Safe", bg=self._btn_bg, fg=C_GREEN, cursor="arrow")
            elif btn_state == "pending":
                self._btn_enabled = False
                self._btn_bg = "#2A3240"
                self._btn_hover = "#2A3240"
                self.btn.configure(text="Updating…", bg=self._btn_bg, fg=C_AMBER, cursor="watch")
            elif btn_state == "blocked":
                self._btn_enabled = True
                self._btn_bg = "#9E2A2B"
                self._btn_hover = "#C0392B"
                self.btn.configure(text="Unblock", bg=self._btn_bg, fg="#FFFFFF", cursor="hand2")
            else:
                self._btn_enabled = True
                self._btn_bg = "#1B4B72"
                self._btn_hover = "#24669B"
                self.btn.configure(text="Block", bg=self._btn_bg, fg="#FFFFFF", cursor="hand2")


# ---------------------------------------------------------------------------
#  Collapsible Connection Hostnames / IPs Inspector Drawer
# ---------------------------------------------------------------------------

def _format_age(age_sec: float) -> str:
    if age_sec < 3.0:
        return "Live"
    if age_sec < 60.0:
        return f"{int(age_sec)}s ago"
    mins = int(age_sec // 60)
    if mins < 60:
        return f"{mins}m ago"
    return f"{mins // 60}h ago"


class _HostRowSlot:
    """Reusable, diff-cached row for displaying one remote Hostname/IP endpoint."""

    def __init__(self, parent, idx: int, on_copy_ip, on_scroll):
        self._bg = C_SURFACE if idx % 2 == 0 else C_SURFACE_ALT
        self._visible = False
        self._cache: tuple | None = None
        self._ip = ""
        self._on_copy_ip = on_copy_ip

        self.frame = tk.Frame(parent, bg=self._bg, height=26)
        self.frame.grid_propagate(False)
        self.frame.grid_columnconfigure(0, weight=3, minsize=210)
        self.frame.grid_columnconfigure(1, weight=2, minsize=130)
        self.frame.grid_columnconfigure(2, weight=1, minsize=86)
        self.frame.grid_columnconfigure(3, weight=1, minsize=82)
        self.frame.grid_columnconfigure(4, weight=1, minsize=82)
        self.frame.grid_columnconfigure(5, weight=0, minsize=68)

        self.host_lbl = tk.Label(self.frame, text="", bg=self._bg, fg=C_TEXT, font=("Segoe UI", 9), anchor="w")
        self.host_lbl.grid(row=0, column=0, padx=(10, 6), sticky="ew")

        self.ip_lbl = tk.Label(self.frame, text="", bg=self._bg, fg="#9CC4E4", font=("Consolas", 9), anchor="w", cursor="hand2")
        self.ip_lbl.grid(row=0, column=1, padx=6, sticky="ew")
        self.ip_lbl.bind("<Button-1>", self._handle_copy)

        self.port_lbl = tk.Label(self.frame, text="", bg=self._bg, fg=C_MUTED, font=("Consolas", 8), anchor="e")
        self.port_lbl.grid(row=0, column=2, padx=6, sticky="e")

        self.rx_lbl = tk.Label(self.frame, text="", bg=self._bg, fg=C_CYAN, font=("Segoe UI Semibold", 8), anchor="e")
        self.rx_lbl.grid(row=0, column=3, padx=6, sticky="e")

        self.tx_lbl = tk.Label(self.frame, text="", bg=self._bg, fg=C_CORAL, font=("Segoe UI Semibold", 8), anchor="e")
        self.tx_lbl.grid(row=0, column=4, padx=6, sticky="e")

        self.age_lbl = tk.Label(self.frame, text="", bg=self._bg, fg=C_GREEN, font=("Segoe UI Semibold", 8), anchor="e")
        self.age_lbl.grid(row=0, column=5, padx=(6, 10), sticky="e")

        for w in (self.frame, self.host_lbl, self.ip_lbl, self.port_lbl, self.rx_lbl, self.tx_lbl, self.age_lbl):
            w.bind("<MouseWheel>", on_scroll)

    def _handle_copy(self, _e=None):
        if self._ip and self._on_copy_ip:
            self._on_copy_ip(self._ip)

    def show(self, idx: int):
        if not self._visible:
            self.frame.grid(row=idx, column=0, sticky="ew", padx=2, pady=0)
            self._visible = True

    def hide(self):
        if self._visible:
            self.frame.grid_forget()
            self._visible = False
            self._cache = None

    def update_data(self, ep: dict):
        ip = ep["ip"]
        self._ip = ip
        hostname = ep.get("hostname", "—")
        if len(hostname) > 40:
            hostname = hostname[:39] + "…"
        host_fg = C_DIM if hostname in ("—", "Resolving…") else C_TEXT

        proto_port = f"{ep['proto']} :{ep['port']}"
        rx_txt = format_bytes(ep["rx"])
        tx_txt = format_bytes(ep["tx"])
        rx_fg = C_CYAN if ep["rx"] > 0 else C_DIM
        tx_fg = C_CORAL if ep["tx"] > 0 else C_DIM
        age_txt = _format_age(ep["age_sec"])
        age_fg = C_GREEN if age_txt == "Live" else C_DIM

        state = (hostname, host_fg, ip, proto_port, rx_txt, rx_fg, tx_txt, tx_fg, age_txt, age_fg)
        if state == self._cache:
            return
        old = self._cache
        self._cache = state

        if old is None or old[0] != hostname or old[1] != host_fg:
            self.host_lbl.configure(text=hostname, fg=host_fg)
        if old is None or old[2] != ip:
            self.ip_lbl.configure(text=ip)
        if old is None or old[3] != proto_port:
            self.port_lbl.configure(text=proto_port)
        if old is None or old[4] != rx_txt or old[5] != rx_fg:
            self.rx_lbl.configure(text=rx_txt, fg=rx_fg)
        if old is None or old[6] != tx_txt or old[7] != tx_fg:
            self.tx_lbl.configure(text=tx_txt, fg=tx_fg)
        if old is None or old[8] != age_txt or old[9] != age_fg:
            self.age_lbl.configure(text=age_txt, fg=age_fg)


class HostInspectorPanel(ctk.CTkFrame):
    """Collapsible GlassWire-style drawer showing remote Hostnames, IPs, Ports, and traffic."""

    MAX_HOST_ROWS = 40

    def __init__(self, master, on_close, on_export_csv):
        super().__init__(
            master,
            fg_color=C_SURFACE,
            border_color="#28405C",
            border_width=1,
            corner_radius=10,
            height=196,
        )
        self.pack_propagate(False)
        self._on_close = on_close
        self._on_export_csv = on_export_csv
        self._slots: list[_HostRowSlot] = []
        self._copy_clear_id: str | None = None

        # Top header bar
        hdr = tk.Frame(self, bg="#162130", height=32)
        hdr.pack(fill="x", padx=4, pady=(4, 0))
        hdr.pack_propagate(False)

        self._title_lbl = tk.Label(
            hdr,
            text="Connections Inspector",
            bg="#162130",
            fg=C_CYAN,
            font=("Segoe UI Semibold", 10),
        )
        self._title_lbl.pack(side="left", padx=(10, 6), pady=4)

        self._count_lbl = tk.Label(
            hdr,
            text="",
            bg="#162130",
            fg=C_MUTED,
            font=("Segoe UI", 8),
        )
        self._count_lbl.pack(side="left", padx=(0, 10), pady=4)

        self._copy_status_lbl = tk.Label(
            hdr,
            text="Click any IP to copy",
            bg="#162130",
            fg=C_DIM,
            font=("Segoe UI", 8),
        )
        self._copy_status_lbl.pack(side="left", pady=4)

        close_btn = tk.Label(
            hdr,
            text="✕ Close",
            bg="#253142",
            fg=C_TEXT,
            font=("Segoe UI Semibold", 8),
            padx=9,
            pady=2,
            cursor="hand2",
        )
        close_btn.pack(side="right", padx=(4, 8), pady=5)
        close_btn.bind("<Button-1>", lambda _e: self._on_close())
        close_btn.bind("<Enter>", lambda _e: close_btn.configure(bg="#35465E"))
        close_btn.bind("<Leave>", lambda _e: close_btn.configure(bg="#253142"))

        export_btn = tk.Label(
            hdr,
            text="⬇ Export Hosts CSV",
            bg="#1A3A52",
            fg=C_CYAN,
            font=("Segoe UI Semibold", 8),
            padx=9,
            pady=2,
            cursor="hand2",
        )
        export_btn.pack(side="right", padx=(4, 4), pady=5)
        export_btn.bind("<Button-1>", lambda _e: self._on_export_csv())
        export_btn.bind("<Enter>", lambda _e: export_btn.configure(bg="#224E6E"))
        export_btn.bind("<Leave>", lambda _e: export_btn.configure(bg="#1A3A52"))

        # Column header row
        cols = tk.Frame(self, bg="#18202C", height=24)
        cols.pack(fill="x", padx=6, pady=(2, 0))
        cols.grid_propagate(False)
        cols.grid_columnconfigure(0, weight=3, minsize=210)
        cols.grid_columnconfigure(1, weight=2, minsize=130)
        cols.grid_columnconfigure(2, weight=1, minsize=86)
        cols.grid_columnconfigure(3, weight=1, minsize=82)
        cols.grid_columnconfigure(4, weight=1, minsize=82)
        cols.grid_columnconfigure(5, weight=0, minsize=68)

        for idx, txt in enumerate(("REMOTE HOSTNAME", "IP ADDRESS", "PROTO : PORT", "DOWNLOAD", "UPLOAD", "ACTIVE")):
            tk.Label(
                cols,
                text=txt,
                bg="#18202C",
                fg=C_MUTED,
                font=("Segoe UI Semibold", 8),
                anchor="w" if idx < 2 else "e",
            ).grid(row=0, column=idx, padx=(10 if idx == 0 else 6, 12 if idx == 5 else 6), pady=3, sticky="ew")

        self.scroll = ctk.CTkScrollableFrame(
            self,
            fg_color=C_SURFACE,
            scrollbar_button_color="#263142",
            scrollbar_button_hover_color="#384861",
            corner_radius=4,
        )
        self.scroll.pack(fill="both", expand=True, padx=4, pady=(1, 4))
        self.scroll.grid_columnconfigure(0, weight=1)

        self._empty_lbl = tk.Label(
            self.scroll,
            text="No remote connections captured for this app in the current session yet.",
            bg=C_SURFACE,
            fg=C_DIM,
            font=("Segoe UI", 9),
            pady=18,
        )

    def _on_scroll(self, event):
        try:
            delta = int(-1 * (event.delta / 120)) * 3
            self.scroll._parent_canvas.yview_scroll(delta, "units")
        except Exception:
            pass

    def _copy_ip(self, ip: str):
        try:
            self.clipboard_clear()
            self.clipboard_append(ip)
            self._copy_status_lbl.configure(text=f"Copied {ip} ✓", fg=C_GREEN)
            if self._copy_clear_id is not None:
                self.after_cancel(self._copy_clear_id)
            self._copy_clear_id = self.after(
                2200, lambda: self._copy_status_lbl.configure(text="Click any IP to copy", fg=C_DIM)
            )
        except Exception:
            pass

    def update_hosts(self, app_name: str, hosts: list[dict]):
        self._title_lbl.configure(text=f"Connections · {app_name}")
        total_cnt = len(hosts)
        self._count_lbl.configure(text=f"({total_cnt} endpoint{'s' if total_cnt != 1 else ''})")

        visible = hosts[: self.MAX_HOST_ROWS]
        if not visible:
            for slot in self._slots:
                slot.hide()
            self._empty_lbl.grid(row=0, column=0, sticky="ew")
            return

        self._empty_lbl.grid_forget()
        while len(self._slots) < len(visible):
            idx = len(self._slots)
            self._slots.append(_HostRowSlot(self.scroll, idx, self._copy_ip, self._on_scroll))

        for idx, ep in enumerate(visible):
            self._slots[idx].show(idx)
            self._slots[idx].update_data(ep)

        for idx in range(len(visible), len(self._slots)):
            self._slots[idx].hide()


# ---------------------------------------------------------------------------
#  Per-App Alerts Rules & History Dialog
# ---------------------------------------------------------------------------

class AlertsDialog(ctk.CTkToplevel):
    """GlassWire-style Alerts configuration & persistent alert history dialog."""

    def __init__(self, master, settings: dict, alerts: list[dict], on_save, on_clear):
        super().__init__(master, fg_color=C_BG)
        self.title("PyWire — Alerts & Rules")
        self.geometry("640x520")
        self.minsize(560, 440)
        self.transient(master)

        ico_path = _get_pywire_icon_path()
        if ico_path:
            try:
                self.after(120, lambda: self.iconbitmap(ico_path))
            except Exception:
                pass

        self._on_save = on_save
        self._on_clear = on_clear

        # --- Rules Card ---
        rules_card = ctk.CTkFrame(
            self, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        rules_card.pack(fill="x", padx=14, pady=(14, 8))

        tk.Label(
            rules_card,
            text="ALERT RULES",
            bg=C_SURFACE,
            fg=C_MUTED,
            font=("Segoe UI Semibold", 9),
        ).pack(anchor="w", padx=14, pady=(10, 6))

        self._enabled_var = tk.BooleanVar(value=settings.get("enabled", True))
        self._new_app_var = tk.BooleanVar(value=settings.get("new_app", True))
        self._toast_var = tk.BooleanVar(value=settings.get("toast", True))
        self._quota_var = tk.StringVar(value=str(settings.get("quota_mb", 500)))

        ctk.CTkSwitch(
            rules_card,
            text="Enable Per-App Alerts",
            variable=self._enabled_var,
            progress_color=C_GREEN,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
        ).pack(anchor="w", padx=14, pady=(2, 6))

        ctk.CTkCheckBox(
            rules_card,
            text="Alert when a brand-new app accesses the internet for the first time",
            variable=self._new_app_var,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        ).pack(anchor="w", padx=18, pady=4)

        ctk.CTkCheckBox(
            rules_card,
            text="Show native Windows tray toast notifications (works while minimized)",
            variable=self._toast_var,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        ).pack(anchor="w", padx=18, pady=4)

        quota_row = tk.Frame(rules_card, bg=C_SURFACE)
        quota_row.pack(fill="x", padx=18, pady=(6, 12))

        tk.Label(
            quota_row,
            text="Daily per-app data alert threshold (MB, 0 = disabled):",
            bg=C_SURFACE,
            fg=C_TEXT,
            font=("Segoe UI", 10),
        ).pack(side="left")

        ctk.CTkEntry(
            quota_row,
            textvariable=self._quota_var,
            width=82,
            height=28,
            fg_color="#0E131B",
            border_color=C_BORDER,
        ).pack(side="left", padx=(8, 10))

        self._save_status = tk.Label(
            quota_row, text="", bg=C_SURFACE, fg=C_GREEN, font=("Segoe UI Semibold", 9)
        )
        self._save_status.pack(side="left", padx=4)

        ctk.CTkButton(
            quota_row,
            text="Save Rules",
            width=96,
            height=28,
            fg_color="#1D5B8A",
            hover_color="#246FA8",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._handle_save,
        ).pack(side="right")

        # --- History Card ---
        hist_card = ctk.CTkFrame(
            self, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        hist_card.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        hist_hdr = tk.Frame(hist_card, bg=C_SURFACE)
        hist_hdr.pack(fill="x", padx=14, pady=(10, 4))

        tk.Label(
            hist_hdr,
            text="RECENT ALERTS",
            bg=C_SURFACE,
            fg=C_MUTED,
            font=("Segoe UI Semibold", 9),
        ).pack(side="left")

        ctk.CTkButton(
            hist_hdr,
            text="Clear History",
            width=96,
            height=26,
            fg_color="#252E3D",
            hover_color="#344259",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=self._handle_clear,
        ).pack(side="right")

        self._hist_scroll = ctk.CTkScrollableFrame(
            hist_card,
            fg_color="#0E131B",
            scrollbar_button_color="#263142",
            corner_radius=6,
        )
        self._hist_scroll.pack(fill="both", expand=True, padx=10, pady=(2, 10))
        self._hist_scroll.grid_columnconfigure(0, weight=1)

        self.refresh_history(alerts)

    def _handle_save(self):
        try:
            quota_mb = max(0, int(self._quota_var.get().strip() or "0"))
        except ValueError:
            messagebox.showwarning("Invalid Threshold", "Enter a whole number of MB (or 0 to disable).", parent=self)
            return
        cfg = {
            "enabled": bool(self._enabled_var.get()),
            "new_app": bool(self._new_app_var.get()),
            "toast": bool(self._toast_var.get()),
            "quota_mb": quota_mb,
        }
        self._on_save(cfg)
        self._save_status.configure(text="Saved ✓")
        self.after(2000, lambda: self._save_status.configure(text="") if self.winfo_exists() else None)

    def _handle_clear(self):
        self._on_clear()
        self.refresh_history([])

    def refresh_history(self, alerts: list[dict]):
        for child in self._hist_scroll.winfo_children():
            child.destroy()

        if not alerts:
            tk.Label(
                self._hist_scroll,
                text="No alerts recorded yet. New apps and quota warnings will appear here.",
                bg="#0E131B",
                fg=C_DIM,
                font=("Segoe UI", 9),
                pady=24,
            ).grid(row=0, column=0, sticky="ew")
            return

        for idx, a in enumerate(alerts):
            bg = C_SURFACE if idx % 2 == 0 else C_SURFACE_ALT
            row = tk.Frame(self._hist_scroll, bg=bg)
            row.grid(row=idx, column=0, sticky="ew", padx=2, pady=1)

            is_quota = a["kind"] == "QUOTA"
            badge_bg = "#4A3611" if is_quota else "#123447"
            badge_fg = C_AMBER if is_quota else C_CYAN
            badge_txt = "QUOTA" if is_quota else "NEW APP"

            tk.Label(
                row,
                text=badge_txt,
                bg=badge_bg,
                fg=badge_fg,
                font=("Segoe UI Semibold", 8),
                width=8,
                pady=2,
            ).pack(side="left", padx=(8, 8), pady=5)

            tk.Label(
                row,
                text=a["message"],
                bg=bg,
                fg=C_TEXT,
                font=("Segoe UI", 9),
                anchor="w",
            ).pack(side="left", fill="x", expand=True, pady=5)

            tk.Label(
                row,
                text=a["created_at"][5:16],  # MM-DD HH:MM
                bg=bg,
                fg=C_DIM,
                font=("Consolas", 8),
            ).pack(side="right", padx=(8, 10), pady=5)


# ---------------------------------------------------------------------------
#  Main PyWire Application (GlassWire-Smooth Architecture)
# ---------------------------------------------------------------------------

class PyWireApp(ctk.CTk):
    VIEW_SESSION = "Session"
    VIEW_TODAY = "Today"
    VIEW_MONTH = "This Month"

    SORT_SPEED = "Active Speed"
    SORT_TOTAL = "Total Usage"
    SORT_NAME = "App Name"

    MAX_VISIBLE_ROWS = 45

    def __init__(self):
        # Set appearance BEFORE super().__init__() to prevent dark/light flash
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__(fg_color=C_BG)

        self.title("PyWire — WARP-Safe Network Monitor & Firewall")
        self.geometry("1040x740")
        self.minsize(880, 620)

        ico_path = _get_pywire_icon_path()
        if ico_path:
            try:
                self.iconbitmap(ico_path)
            except Exception:
                pass

        self.engine = NetworkMonitorEngine()
        self._quitting = False
        self._is_hidden = False

        self._current_view = self.VIEW_SESSION
        self._current_sort = self.SORT_TOTAL
        self._search_var = tk.StringVar()
        self._search_debounce_id: str | None = None

        self._latest_session_rows: list[dict] = []
        self._db_today_cache: dict[str, dict] = {}
        self._db_month_cache: dict[str, dict] = {}
        self._pending_fw_keys: set[str] = set()

        self._row_pool: list[AppRowSlot] = []
        self._sample_tick = 0
        self._anim_after_id: str | None = None
        self._sample_after_id: str | None = None

        # Connection Host Inspector & Per-App Alerts state
        self._selected_app: tuple[str, str, str] | None = None
        self._inspector_visible = False
        self._alert_settings: dict = self.engine.usage_db.get_alert_settings()
        self._unread_alerts = 0
        self._quota_alerted_today: set[tuple[str, str]] = set()
        self._banner_alert: dict | None = None
        self._banner_visible = False
        self._banner_block_visible = True
        self._banner_after_id: str | None = None
        self._alerts_dialog: AlertsDialog | None = None

        # Start Menu shortcut (only spawns PowerShell if .lnk doesn't exist)
        threading.Thread(target=ensure_start_menu_shortcut, daemon=True).start()

        # Isolated Win32 System Tray Icon
        self.tray = Win32TrayIcon(
            on_open=self.show_from_tray,
            on_unblock_all=self._handle_tray_unblock,
            on_quit=self.quit_app,
        )
        self.tray.start()

        self._build_ui()
        self._search_var.trace_add("write", self._on_search_changed)
        self.bind("<Escape>", lambda _e: self._close_host_inspector())

        self.engine.start()
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        # Load initial startup toggle state & DB totals asynchronously (zero UI freeze!)
        threading.Thread(target=self._init_async_state, daemon=True).start()

        # Start independent high-frequency sampler (5 Hz) + silky 60 FPS graph animator
        self._sample_after_id = self.after(SAMPLE_INTERVAL_MS, self._sample_loop)
        self._anim_after_id = self.after(16, self._animate_loop)

        if "--minimized" in sys.argv:
            self.after(50, self.hide_to_tray)

    # ------------------------------------------------------------------ Async Init
    def _init_async_state(self):
        enabled = is_boot_at_startup_enabled()
        today = self.engine.usage_db.query_today()
        month = self.engine.usage_db.query_month()

        def apply():
            if self._quitting:
                return
            self._db_today_cache = today
            self._db_month_cache = month
            if enabled:
                self.startup_switch.select()
            else:
                self.startup_switch.deselect()
            self._update_total_cards()
            self._render_table()

        self.after(0, apply)

    # ------------------------------------------------------------------ UI Layout
    def _build_ui(self):
        # 1. Top Navigation Header
        header = ctk.CTkFrame(
            self,
            fg_color=C_SURFACE,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        header.pack(fill="x", padx=14, pady=(12, 6))

        brand_box = tk.Frame(header, bg=C_SURFACE)
        brand_box.pack(side="left", padx=14, pady=9)

        tk.Label(
            brand_box,
            text="PyWire",
            bg=C_SURFACE,
            fg=C_TEXT,
            font=("Segoe UI", 16, "bold"),
        ).pack(side="left")

        tk.Label(
            brand_box,
            text="  ● WARP-Safe · Passive Sniff",
            bg=C_SURFACE,
            fg=C_GREEN,
            font=("Segoe UI Semibold", 9),
        ).pack(side="left", padx=(8, 0), pady=(3, 0))

        self.tray_btn = ctk.CTkButton(
            header,
            text="Hide to Tray",
            width=104,
            height=30,
            corner_radius=7,
            fg_color="#1D2634",
            hover_color="#283548",
            border_color=C_BORDER,
            border_width=1,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self.hide_to_tray,
        )
        self.tray_btn.pack(side="right", padx=(6, 12), pady=9)

        self.clear_btn = ctk.CTkButton(
            header,
            text="Unblock All",
            width=104,
            height=30,
            corner_radius=7,
            fg_color="#252E3D",
            hover_color="#323F54",
            border_color=C_BORDER,
            border_width=1,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._handle_clear_blocks,
        )
        self.clear_btn.pack(side="right", padx=(6, 4), pady=9)

        self.alerts_btn = ctk.CTkButton(
            header,
            text="🔔 Alerts",
            width=96,
            height=30,
            corner_radius=7,
            fg_color="#1D2634",
            hover_color="#283548",
            border_color=C_BORDER,
            border_width=1,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._open_alerts_dialog,
        )
        self.alerts_btn.pack(side="right", padx=(6, 4), pady=9)

        # 2. Four GlassWire-Style Live Metric Cards
        cards_row = tk.Frame(self, bg=C_BG)
        cards_row.pack(fill="x", padx=14, pady=(0, 6))
        for col in range(4):
            cards_row.grid_columnconfigure(col, weight=1, uniform="cards")

        self.rx_card_val = self._make_metric_card(cards_row, 0, "DOWNLOAD SPEED", "0 B/s", C_CYAN)
        self.tx_card_val = self._make_metric_card(cards_row, 1, "UPLOAD SPEED", "0 B/s", C_CORAL)
        self.today_card_val = self._make_metric_card(cards_row, 2, "TODAY'S TRAFFIC", "▼ 0 B  ·  ▲ 0 B", "#8CE0A8")
        self.month_card_val = self._make_metric_card(cards_row, 3, "THIS MONTH", "▼ 0 B  ·  ▲ 0 B", "#F2CF7E")

        # 2b. Collapsible In-App Alert Banner (hidden until an alert fires)
        self._alert_banner = ctk.CTkFrame(
            self,
            fg_color="#1B2534",
            border_color=C_AMBER,
            border_width=1,
            corner_radius=8,
        )
        self._banner_lbl = tk.Label(
            self._alert_banner,
            text="",
            bg="#1B2534",
            fg=C_TEXT,
            font=("Segoe UI Semibold", 10),
            anchor="w",
        )
        self._banner_lbl.pack(side="left", fill="x", expand=True, padx=(12, 8), pady=6)

        self._banner_dismiss_btn = ctk.CTkButton(
            self._alert_banner,
            text="✕",
            width=26,
            height=24,
            corner_radius=5,
            fg_color="#283548",
            hover_color="#394B63",
            command=self._dismiss_alert_banner,
        )
        self._banner_dismiss_btn.pack(side="right", padx=(4, 8), pady=5)

        self._banner_block_btn = ctk.CTkButton(
            self._alert_banner,
            text="Block",
            width=66,
            height=24,
            corner_radius=5,
            fg_color="#9E2A2B",
            hover_color="#C0392B",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=self._banner_block_app,
        )
        self._banner_block_btn.pack(side="right", padx=3, pady=5)

        self._banner_inspect_btn = ctk.CTkButton(
            self._alert_banner,
            text="Inspect Hosts",
            width=96,
            height=24,
            corner_radius=5,
            fg_color="#1B4B72",
            hover_color="#24669B",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=self._banner_inspect_app,
        )
        self._banner_inspect_btn.pack(side="right", padx=3, pady=5)

        # 3. 60 FPS Live Area Graph
        self.graph = GlassWireGraph(self)
        self.graph.pack(fill="x", padx=14, pady=(0, 6))

        # 4. Controls Toolbar (View Switcher + Search + Sort + Boot at Startup)
        ctrl_bar = ctk.CTkFrame(
            self,
            fg_color=C_SURFACE,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        ctrl_bar.pack(fill="x", padx=14, pady=(0, 6))

        self.view_seg = ctk.CTkSegmentedButton(
            ctrl_bar,
            values=[self.VIEW_SESSION, self.VIEW_TODAY, self.VIEW_MONTH],
            selected_color="#1D5B8A",
            selected_hover_color="#246FA8",
            unselected_color="#1A222E",
            unselected_hover_color="#222C3B",
            fg_color="#0E131B",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=self._on_view_changed,
        )
        self.view_seg.set(self.VIEW_SESSION)
        self.view_seg.pack(side="left", padx=(10, 10), pady=7)

        # Search input with clear button
        search_entry = ctk.CTkEntry(
            ctrl_bar,
            textvariable=self._search_var,
            placeholder_text="Filter applications…",
            width=195,
            height=29,
            corner_radius=7,
            fg_color="#0E131B",
            border_color=C_BORDER,
            font=ctk.CTkFont(family="Segoe UI", size=12),
        )
        search_entry.pack(side="left", padx=(2, 4), pady=7)

        self.clear_search_btn = ctk.CTkButton(
            ctrl_bar,
            text="✕",
            width=26,
            height=28,
            corner_radius=6,
            fg_color="#1A222E",
            hover_color="#283446",
            text_color=C_MUTED,
            command=lambda: self._search_var.set(""),
        )
        self.clear_search_btn.pack(side="left", padx=(0, 10), pady=7)

        # Sort dropdown
        self.sort_menu = ctk.CTkOptionMenu(
            ctrl_bar,
            values=[self.SORT_TOTAL, self.SORT_SPEED, self.SORT_NAME],
            width=124,
            height=29,
            corner_radius=7,
            fg_color="#1A222E",
            button_color="#233042",
            button_hover_color="#2D3D54",
            dropdown_fg_color=C_SURFACE,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=self._on_sort_changed,
        )
        self.sort_menu.set(self.SORT_TOTAL)
        self.sort_menu.pack(side="left", padx=(0, 8), pady=7)

        # Export CSV button
        self.export_btn = ctk.CTkButton(
            ctrl_bar,
            text="⬇ Export CSV",
            width=106,
            height=29,
            corner_radius=7,
            fg_color="#173448",
            hover_color="#1F4863",
            border_color="#245373",
            border_width=1,
            text_color=C_CYAN,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            command=self._export_usage_csv,
        )
        self.export_btn.pack(side="left", padx=(0, 8), pady=7)

        # Boot at Startup switch
        self.startup_switch = ctk.CTkSwitch(
            ctrl_bar,
            text="Boot at Startup",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            progress_color=C_GREEN,
            button_color="#E6EDF3",
            command=self._on_toggle_startup,
        )
        self.startup_switch.pack(side="right", padx=14, pady=7)

        # 5. Table Container Card (Header + Scrollable Recycled Rows)
        self.table_card = ctk.CTkFrame(
            self,
            fg_color=C_SURFACE,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        self.table_card.pack(fill="both", expand=True, padx=14, pady=(0, 10))

        cols_hdr = tk.Frame(self.table_card, bg="#18202C", height=30)
        cols_hdr.pack(fill="x", padx=6, pady=(6, 0))
        cols_hdr.grid_propagate(False)
        cols_hdr.grid_columnconfigure(0, weight=3, minsize=230)
        cols_hdr.grid_columnconfigure(1, weight=1, minsize=95)
        cols_hdr.grid_columnconfigure(2, weight=1, minsize=95)
        cols_hdr.grid_columnconfigure(3, weight=1, minsize=125)
        cols_hdr.grid_columnconfigure(4, weight=0, minsize=118)

        self._col_header_lbls: list[tk.Label] = []
        headers = ["APPLICATION  (click row to inspect hosts)", "DOWNLOAD / S", "UPLOAD / S", "TOTAL USAGE", "FIREWALL"]
        for idx, text in enumerate(headers):
            lbl = tk.Label(
                cols_hdr,
                text=text,
                bg="#18202C",
                fg=C_MUTED,
                font=("Segoe UI Semibold", 8),
                anchor="w" if idx == 0 else "e",
            )
            pad_l = 16 if idx == 0 else 8
            pad_r = 28 if idx == 4 else 8
            lbl.grid(row=0, column=idx, padx=(pad_l, pad_r), pady=6, sticky="ew")
            self._col_header_lbls.append(lbl)

        self.scroll_frame = ctk.CTkScrollableFrame(
            self.table_card,
            fg_color=C_SURFACE,
            scrollbar_button_color="#263142",
            scrollbar_button_hover_color="#384861",
            corner_radius=6,
        )
        self.scroll_frame.pack(fill="both", expand=True, padx=4, pady=(2, 6))
        self.scroll_frame.grid_columnconfigure(0, weight=1)

        # Empty-state label when search matches nothing
        self._empty_lbl = tk.Label(
            self.scroll_frame,
            text="Waiting for network traffic…",
            bg=C_SURFACE,
            fg=C_DIM,
            font=("Segoe UI", 10),
            pady=24,
        )

        # 6. Collapsible Connection Hostnames / IPs Inspector Drawer (hidden until row clicked)
        self.host_inspector = HostInspectorPanel(
            self,
            on_close=self._close_host_inspector,
            on_export_csv=self._export_hosts_csv,
        )

    def _make_metric_card(self, parent, col: int, title: str, initial_val: str, accent: str) -> tk.Label:
        pad_l = 0 if col == 0 else 4
        pad_r = 0 if col == 3 else 4
        card = ctk.CTkFrame(
            parent,
            fg_color=C_SURFACE,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=9,
        )
        card.grid(row=0, column=col, sticky="ew", padx=(pad_l, pad_r))

        inner = tk.Frame(card, bg=C_SURFACE)
        inner.pack(fill="x", padx=12, pady=8)

        tk.Label(
            inner,
            text=title,
            bg=C_SURFACE,
            fg=C_MUTED,
            font=("Segoe UI Semibold", 8),
            anchor="w",
        ).pack(fill="x", anchor="w")

        val_lbl = tk.Label(
            inner,
            text=initial_val,
            bg=C_SURFACE,
            fg=accent,
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        )
        val_lbl.pack(fill="x", anchor="w", pady=(2, 0))
        return val_lbl

    def _on_row_mousewheel(self, event):
        """Forward mousewheel smoothly from row child widgets to scrollable canvas."""
        try:
            canvas = self.scroll_frame._parent_canvas
            delta = int(-1 * (event.delta / 120)) * 3
            canvas.yview_scroll(delta, "units")
        except Exception:
            pass

    # ------------------------------------------------------------------ UI Events
    def _on_view_changed(self, value: str):
        self._current_view = value
        if value == self.VIEW_SESSION:
            headers = ["APPLICATION  (click row to inspect hosts)", "DOWNLOAD / S", "UPLOAD / S", "TOTAL USAGE", "FIREWALL"]
        else:
            headers = ["APPLICATION  (click row to inspect hosts)", "DOWNLOADED", "UPLOADED", "TOTAL USAGE", "FIREWALL"]
        for lbl, txt in zip(self._col_header_lbls, headers):
            lbl.configure(text=txt)

        if value == self.VIEW_TODAY:
            self._db_today_cache = self.engine.usage_db.query_today()
        elif value == self.VIEW_MONTH:
            self._db_month_cache = self.engine.usage_db.query_month()

        # Instant re-render (zero blank delay!)
        self._render_table()

    def _on_sort_changed(self, value: str):
        self._current_sort = value
        self._render_table()

    def _on_search_changed(self, *_args):
        if self._search_debounce_id is not None:
            self.after_cancel(self._search_debounce_id)
        self._search_debounce_id = self.after(60, self._render_table)

    def _handle_block_click(self, app_key: str, app_name: str, exe_path: str):
        """Execute Windows Firewall netsh call off the UI thread so animations never hitch."""
        if app_key in self._pending_fw_keys:
            return
        self._pending_fw_keys.add(app_key)
        self._render_table()

        def worker():
            ok, msg = self.engine.toggle_firewall_block(app_key, app_name, exe_path)

            def done():
                self._pending_fw_keys.discard(app_key)
                self._render_table()
                if not ok and not self._quitting:
                    messagebox.showwarning("Firewall Notice", msg)

            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _handle_clear_blocks(self):
        """Unblock all apps off the UI thread."""
        self.clear_btn.configure(state="disabled", text="Clearing…")

        def worker():
            self.engine.clear_all_blocks()

            def done():
                if self._quitting:
                    return
                self.clear_btn.configure(state="normal", text="Unblock All")
                self._render_table()
                messagebox.showinfo("Firewall Reset", "All PyWire firewall blocks have been removed.")

            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_toggle_startup(self):
        """Toggle elevated Task Scheduler ONLOGON task asynchronously."""
        is_enabled = bool(self.startup_switch.get())
        self.startup_switch.configure(state="disabled")

        def worker():
            ok, msg = set_boot_at_startup(is_enabled)

            def done():
                if self._quitting:
                    return
                self.startup_switch.configure(state="normal")
                if not ok:
                    messagebox.showwarning("Startup Notice", msg)
                    if is_enabled:
                        self.startup_switch.deselect()
                    else:
                        self.startup_switch.select()

            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ Loops (5 Hz Data + 60 FPS Graph)
    def _sample_loop(self):
        if self._quitting:
            return

        if self.engine.error_message:
            msg = self.engine.error_message
            self.engine.error_message = None
            messagebox.showerror(
                "Driver Error",
                f"WinDivert failed to start:\n{msg}\n\n"
                "Troubleshooting:\n"
                "1. Make sure you run this script as Administrator.\n"
                "2. If an antivirus (e.g. Kaspersky) blocked WinDivert64.sys as a 'RiskTool',\n"
                "   add an exclusion in your antivirus settings for the pydivert folder or restore the file.",
            )
            self._real_quit()
            return

        rows, rx_sec, tx_sec = self.engine.sample_interval()
        self._latest_session_rows = rows
        self.graph.push_sample(rx_sec, tx_sec)

        self._sample_tick += 1

        # Refresh DB totals (1s when open, 5s when minimized so quota alerts stay live in tray)
        refresh_db = (self._sample_tick % 5 == 0) if not self._is_hidden else (self._sample_tick % 25 == 0)
        if refresh_db:
            self._db_today_cache = self.engine.usage_db.query_today()
            if not self._is_hidden:
                self._db_month_cache = self.engine.usage_db.query_month()
                self._update_total_cards()

        # Evaluate per-app alerts every 1s (works even while minimized to tray!)
        if self._sample_tick % 5 == 0:
            self._check_alerts()

        # Skip UI widget updates when hidden in system tray (near-0% background CPU)
        if not self._is_hidden:
            self.rx_card_val.configure(text=format_rate(rx_sec))
            self.tx_card_val.configure(text=format_rate(tx_sec))

            # Refresh app list rows every 400ms (2.5 Hz) — crisp yet ultra-low CPU
            if self._sample_tick % 2 == 0:
                self._render_table()

            # Refresh open Host Inspector drawer every 1.0s
            if self._inspector_visible and self._selected_app and self._sample_tick % 5 == 0:
                self._refresh_host_inspector()

        self._sample_after_id = self.after(SAMPLE_INTERVAL_MS, self._sample_loop)

    def _animate_loop(self):
        """60 FPS (~16ms) smooth graph animation loop."""
        if self._quitting:
            return
        if not self._is_hidden:
            self.graph.render_frame()
        # Drop frame polling to 200ms while minimized in tray
        interval = 200 if self._is_hidden else 16
        self._anim_after_id = self.after(interval, self._animate_loop)

    # ------------------------------------------------------------------ Table & Totals Rendering
    def _update_total_cards(self):
        t_rx = sum(d["rx"] for d in self._db_today_cache.values())
        t_tx = sum(d["tx"] for d in self._db_today_cache.values())
        self.today_card_val.configure(text=f"▼ {format_bytes(t_rx)}  ·  ▲ {format_bytes(t_tx)}")

        m_rx = sum(d["rx"] for d in self._db_month_cache.values())
        m_tx = sum(d["tx"] for d in self._db_month_cache.values())
        self.month_card_val.configure(text=f"▼ {format_bytes(m_rx)}  ·  ▲ {format_bytes(m_tx)}")

    def _build_display_rows(self) -> list[dict]:
        search = self._search_var.get().strip().lower()
        blocked_keys = self.engine.blocked_apps

        if self._current_view == self.VIEW_SESSION:
            rows = [
                {**r, "blocked": r["key"] in blocked_keys}
                for r in self._latest_session_rows
            ]
        else:
            src = self._db_today_cache if self._current_view == self.VIEW_TODAY else self._db_month_cache
            # Live speed lookup so active indicator stripe still lights up in Today/Month views
            live_speeds = {
                r["key"]: (r["rx_sec"], r["tx_sec"])
                for r in self._latest_session_rows
            }
            rows = []
            for app_key, d in src.items():
                rx_s, tx_s = live_speeds.get(app_key, (0, 0))
                rows.append(
                    {
                        "key": app_key,
                        "name": d["name"],
                        "exe": app_key if os.path.sep in app_key else "",
                        "rx_sec": rx_s,
                        "tx_sec": tx_s,
                        "rx_total": d["rx"],
                        "tx_total": d["tx"],
                        "blocked": app_key in blocked_keys,
                    }
                )

        if search:
            rows = [
                r for r in rows
                if search in r["name"].lower() or search in r.get("exe", "").lower()
            ]

        if self._current_sort == self.SORT_SPEED:
            rows.sort(key=lambda r: (r["rx_sec"] + r["tx_sec"], r["rx_total"] + r["tx_total"]), reverse=True)
        elif self._current_sort == self.SORT_NAME:
            rows.sort(key=lambda r: r["name"].lower())
        else:
            rows.sort(key=lambda r: (r["rx_total"] + r["tx_total"]), reverse=True)

        return rows

    def _render_table(self):
        if self._quitting or self._is_hidden:
            return

        display_rows = self._build_display_rows()[: self.MAX_VISIBLE_ROWS]
        count = len(display_rows)
        is_session = self._current_view == self.VIEW_SESSION

        if count == 0:
            for slot in self._row_pool:
                slot.hide()
            search = self._search_var.get().strip()
            msg = f'No applications matching "{search}"' if search else "Waiting for network traffic…"
            self._empty_lbl.configure(text=msg)
            self._empty_lbl.grid(row=0, column=0, sticky="ew")
            return

        self._empty_lbl.grid_forget()

        # Grow reusable pool lazily (never destroys widgets!)
        while len(self._row_pool) < count:
            idx = len(self._row_pool)
            self._row_pool.append(
                AppRowSlot(
                    self.scroll_frame,
                    idx,
                    on_block_click=self._handle_block_click,
                    on_row_select=self._on_row_select,
                    on_scroll=self._on_row_mousewheel,
                )
            )

        max_total = max((r["rx_total"] + r["tx_total"] for r in display_rows), default=1)
        selected_key = self._selected_app[0] if (self._inspector_visible and self._selected_app) else None

        for idx, r in enumerate(display_rows):
            slot = self._row_pool[idx]
            slot.show(idx)
            slot.update_data(
                r=r,
                is_session=is_session,
                max_total=max_total,
                is_pending=(r["key"] in self._pending_fw_keys),
                selected=(r["key"] == selected_key),
            )

        for idx in range(count, len(self._row_pool)):
            self._row_pool[idx].hide()

    # ------------------------------------------------------------------ Hostnames / IPs Inspector
    def _on_row_select(self, app_key: str, app_name: str, exe_path: str):
        """Toggle or switch the Connection Hostnames / IPs Inspector drawer for an app."""
        if self._inspector_visible and self._selected_app and self._selected_app[0] == app_key:
            self._close_host_inspector()
            return
        self._selected_app = (app_key, app_name, exe_path)
        if not self._inspector_visible:
            self._inspector_visible = True
            self.host_inspector.pack(fill="x", padx=14, pady=(0, 12))
        self._refresh_host_inspector()
        self._render_table()

    def _refresh_host_inspector(self):
        if not self._selected_app:
            return
        app_key, app_name, _ = self._selected_app
        hosts = self.engine.get_app_hosts(app_key)
        self.host_inspector.update_hosts(app_name, hosts)

    def _close_host_inspector(self):
        if not self._inspector_visible:
            return
        self._inspector_visible = False
        self._selected_app = None
        self.host_inspector.pack_forget()
        self._render_table()

    # ------------------------------------------------------------------ Per-App Alerts Engine & UI
    def _check_alerts(self):
        """Evaluate new-app first-connection alerts and daily per-app quota alerts."""
        new_apps = self.engine.pop_new_apps()
        cfg = self._alert_settings
        enabled = cfg.get("enabled", True)

        for app_key, app_name, exe_path in new_apps:
            # Persist known app in SQLite off the UI thread
            threading.Thread(
                target=self.engine.usage_db.mark_app_known,
                args=(app_key, app_name),
                daemon=True,
            ).start()
            if enabled and cfg.get("new_app", True):
                self._fire_alert(
                    kind="NEW_APP",
                    app_key=app_key,
                    app_name=app_name,
                    exe_path=exe_path,
                    title="PyWire — New App Connected",
                    message=f"{app_name} accessed the network for the first time.",
                )

        quota_mb = cfg.get("quota_mb", 500)
        if enabled and quota_mb > 0 and self._db_today_cache:
            quota_bytes = quota_mb * 1024 * 1024
            today_str = datetime.now().strftime("%Y-%m-%d")
            # Prune stale days from dedup set
            if self._quota_alerted_today and any(d != today_str for d, _ in self._quota_alerted_today):
                self._quota_alerted_today = {(d, k) for d, k in self._quota_alerted_today if d == today_str}

            for app_key, d in self._db_today_cache.items():
                name = d["name"]
                if (
                    name == "System / Other"
                    or name.lower() in PROTECTED_EXES
                    or (today_str, app_key) in self._quota_alerted_today
                ):
                    continue
                total = d["rx"] + d["tx"]
                if total >= quota_bytes:
                    self._quota_alerted_today.add((today_str, app_key))
                    exe_path = app_key if os.path.sep in app_key else ""
                    self._fire_alert(
                        kind="QUOTA",
                        app_key=app_key,
                        app_name=name,
                        exe_path=exe_path,
                        title="PyWire — High Data Usage Alert",
                        message=f"{name} exceeded {quota_mb} MB today ({format_bytes(total)} total).",
                    )

    def _fire_alert(
        self,
        kind: str,
        app_key: str,
        app_name: str,
        exe_path: str,
        title: str,
        message: str,
    ):
        # Log alert to SQLite off the UI thread
        threading.Thread(
            target=self.engine.usage_db.log_alert,
            args=(kind, app_key, app_name, message),
            daemon=True,
        ).start()

        # Native Windows tray toast notification
        if self._alert_settings.get("toast", True) and hasattr(self, "tray") and self.tray:
            self.tray.show_balloon(title, message, warning=(kind == "QUOTA"))

        # Update unread badge count (unless user already has the Alerts dialog open)
        dialog_open = bool(self._alerts_dialog and self._alerts_dialog.winfo_exists())
        if not dialog_open:
            self._unread_alerts += 1
            self._update_alerts_badge()

        # Show sleek in-app banner if window is open
        if not self._is_hidden:
            self._show_alert_banner(kind, app_key, app_name, exe_path, message)

        # Live-refresh open AlertsDialog if visible
        if dialog_open:
            self.after(150, lambda: self._alerts_dialog.refresh_history(self.engine.usage_db.get_alerts()) if (self._alerts_dialog and self._alerts_dialog.winfo_exists()) else None)

    def _update_alerts_badge(self):
        if self._unread_alerts > 0:
            self.alerts_btn.configure(
                text=f"🔔 Alerts ({self._unread_alerts})",
                fg_color="#3D2E10",
                hover_color="#523E16",
                border_color=C_AMBER,
                text_color=C_AMBER,
            )
        else:
            self.alerts_btn.configure(
                text="🔔 Alerts",
                fg_color="#1D2634",
                hover_color="#283548",
                border_color=C_BORDER,
                text_color=C_TEXT,
            )

    def _show_alert_banner(self, kind: str, app_key: str, app_name: str, exe_path: str, message: str):
        self._banner_alert = {"kind": kind, "key": app_key, "name": app_name, "exe": exe_path}
        border_col = C_AMBER if kind == "QUOTA" else C_CYAN
        prefix = "⚠️  " if kind == "QUOTA" else "🆕  "
        self._alert_banner.configure(border_color=border_col)
        self._banner_lbl.configure(text=prefix + message)

        # Hide Block button for WARP-protected services
        if app_name.lower() in PROTECTED_EXES or not exe_path:
            if self._banner_block_visible:
                self._banner_block_btn.pack_forget()
                self._banner_block_visible = False
        else:
            if not self._banner_block_visible:
                self._banner_block_btn.pack(side="right", padx=3, pady=5, before=self._banner_inspect_btn)
                self._banner_block_visible = True

        if not self._banner_visible:
            self._alert_banner.pack(fill="x", padx=14, pady=(0, 6), before=self.graph)
            self._banner_visible = True

        if self._banner_after_id is not None:
            self.after_cancel(self._banner_after_id)
        self._banner_after_id = self.after(12000, self._dismiss_alert_banner)

    def _dismiss_alert_banner(self):
        if self._banner_after_id is not None:
            try:
                self.after_cancel(self._banner_after_id)
            except Exception:
                pass
            self._banner_after_id = None
        if self._banner_visible:
            self._alert_banner.pack_forget()
            self._banner_visible = False
        self._banner_alert = None

    def _banner_inspect_app(self):
        if not self._banner_alert:
            return
        a = self._banner_alert
        self._dismiss_alert_banner()
        self._selected_app = (a["key"], a["name"], a["exe"])
        if not self._inspector_visible:
            self._inspector_visible = True
            self.host_inspector.pack(fill="x", padx=14, pady=(0, 12))
        self._refresh_host_inspector()
        self._render_table()

    def _banner_block_app(self):
        if not self._banner_alert:
            return
        a = self._banner_alert
        self._dismiss_alert_banner()
        self._handle_block_click(a["key"], a["name"], a["exe"])

    def _open_alerts_dialog(self):
        self._unread_alerts = 0
        self._update_alerts_badge()
        if self._alerts_dialog and self._alerts_dialog.winfo_exists():
            self._alerts_dialog.lift()
            self._alerts_dialog.focus_force()
            self._alerts_dialog.refresh_history(self.engine.usage_db.get_alerts())
            return

        alerts = self.engine.usage_db.get_alerts()
        self._alerts_dialog = AlertsDialog(
            self,
            settings=dict(self._alert_settings),
            alerts=alerts,
            on_save=self._save_alert_settings,
            on_clear=self._clear_alert_history,
        )
        self._unread_alerts = 0
        self._update_alerts_badge()

    def _save_alert_settings(self, cfg: dict):
        self._alert_settings = dict(cfg)
        # Allow re-alerting today if user lowered the threshold
        self._quota_alerted_today.clear()
        threading.Thread(
            target=self.engine.usage_db.save_alert_settings,
            args=(cfg,),
            daemon=True,
        ).start()

    def _clear_alert_history(self):
        threading.Thread(target=self.engine.usage_db.clear_alerts, daemon=True).start()

    # ------------------------------------------------------------------ CSV Usage & Hosts Exports
    def _export_usage_csv(self):
        """Export the full current view (Session / Today / This Month) to an Excel-friendly CSV."""
        rows = self._build_display_rows()
        if not rows:
            messagebox.showinfo("Export CSV", "No usage data available to export for the current view.")
            return

        now = datetime.now()
        if self._current_view == self.VIEW_SESSION:
            default_name = f"pywire_session_{now.strftime('%Y-%m-%d_%H%M')}.csv"
        elif self._current_view == self.VIEW_TODAY:
            default_name = f"pywire_today_{now.strftime('%Y-%m-%d')}.csv"
        else:
            default_name = f"pywire_month_{now.strftime('%Y-%m')}.csv"

        path = filedialog.asksaveasfilename(
            title="Export PyWire Usage to CSV",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[("CSV Spreadsheet", "*.csv"), ("All Files", "*.*")],
        )
        if not path:
            return

        try:
            self._write_usage_csv_file(path, rows)
            messagebox.showinfo(
                "Export Complete",
                f"Exported {len(rows)} application row(s) ({self._current_view}) to:\n{path}",
            )
        except Exception as exc:
            messagebox.showerror("Export Error", f"Failed to write CSV file:\n{exc}")

    def _write_usage_csv_file(self, path: str, rows: list[dict]):
        exported_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        is_session = self._current_view == self.VIEW_SESSION
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            headers = [
                "View",
                "Exported At",
                "Application",
                "Executable Path",
                "Download (Bytes)",
                "Upload (Bytes)",
                "Total (Bytes)",
                "Download",
                "Upload",
                "Total",
            ]
            if is_session:
                headers.extend(["Current Download/s", "Current Upload/s"])
            headers.append("Firewall Status")
            writer.writerow(headers)

            for r in rows:
                rx_b = r["rx_total"]
                tx_b = r["tx_total"]
                tot_b = rx_b + tx_b
                if r["name"].lower() in PROTECTED_EXES:
                    fw = "WARP Safe (Protected)"
                elif r.get("blocked", False):
                    fw = "Blocked"
                else:
                    fw = "Allowed"

                line = [
                    self._current_view,
                    exported_at,
                    r["name"],
                    r.get("exe", ""),
                    rx_b,
                    tx_b,
                    tot_b,
                    format_bytes(rx_b),
                    format_bytes(tx_b),
                    format_bytes(tot_b),
                ]
                if is_session:
                    line.extend([format_rate(r.get("rx_sec", 0)), format_rate(r.get("tx_sec", 0))])
                line.append(fw)
                writer.writerow(line)

    def _export_hosts_csv(self):
        """Export the inspected app's remote Hostnames/IPs & traffic to CSV."""
        if not self._selected_app:
            return
        app_key, app_name, _ = self._selected_app
        hosts = self.engine.get_app_hosts(app_key)
        if not hosts:
            messagebox.showinfo("Export Hosts CSV", f"No remote endpoints recorded for {app_name} in this session yet.")
            return

        safe_name = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in app_name)
        default_name = f"pywire_hosts_{safe_name}_{datetime.now().strftime('%Y-%m-%d_%H%M')}.csv"
        path = filedialog.asksaveasfilename(
            title=f"Export Connections for {app_name}",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=[("CSV Spreadsheet", "*.csv"), ("All Files", "*.*")],
        )
        if not path:
            return

        try:
            self._write_hosts_csv_file(path, app_name, hosts)
            messagebox.showinfo(
                "Export Complete",
                f"Exported {len(hosts)} remote connection(s) for {app_name} to:\n{path}",
            )
        except Exception as exc:
            messagebox.showerror("Export Error", f"Failed to write CSV file:\n{exc}")

    def _write_hosts_csv_file(self, path: str, app_name: str, hosts: list[dict]):
        exported_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Application",
                "Exported At",
                "Remote Hostname",
                "IP Address",
                "Protocol",
                "Remote Port",
                "Download (Bytes)",
                "Upload (Bytes)",
                "Total (Bytes)",
                "Download",
                "Upload",
                "Total",
                "Last Active",
            ])
            for ep in hosts:
                writer.writerow([
                    app_name,
                    exported_at,
                    ep.get("hostname", ""),
                    ep["ip"],
                    ep["proto"],
                    ep["port"],
                    ep["rx"],
                    ep["tx"],
                    ep["total"],
                    format_bytes(ep["rx"]),
                    format_bytes(ep["tx"]),
                    format_bytes(ep["total"]),
                    _format_age(ep["age_sec"]),
                ])

    # ------------------------------------------------------------------ System Tray Actions
    def hide_to_tray(self):
        """Minimize PyWire into the system notification area."""
        self._is_hidden = True
        self.withdraw()

    def show_from_tray(self):
        """Thread-safe request to restore and focus the main window from tray."""
        self.after(0, self._restore_window)

    def _restore_window(self):
        if self._quitting:
            return
        self._is_hidden = False
        self.deiconify()
        self.lift()
        self.focus_force()
        self._db_today_cache = self.engine.usage_db.query_today()
        self._db_month_cache = self.engine.usage_db.query_month()
        self._update_total_cards()
        self._render_table()
        self.graph.render_frame()

    def _handle_tray_unblock(self):
        """Thread-safe request from tray context menu to unblock all apps."""
        self.after(0, self._handle_clear_blocks)

    def quit_app(self):
        """Cleanly terminate the application and remove the tray icon."""
        self.after(0, self._real_quit)

    def _real_quit(self):
        if self._quitting:
            return
        self._quitting = True

        for aid in (
            self._anim_after_id,
            self._sample_after_id,
            self._search_debounce_id,
            self._banner_after_id,
        ):
            if aid is not None:
                try:
                    self.after_cancel(aid)
                except Exception:
                    pass

        if hasattr(self, "tray") and self.tray:
            self.tray.stop()
        self.engine.stop()
        self.engine.clear_all_blocks()
        try:
            self.quit()
            self.destroy()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        if not is_admin():
            if "--elevated-retry" not in sys.argv and relaunch_as_admin():
                sys.exit(0)
            msg = (
                "PyWire requires Administrator privileges to capture network traffic.\n"
                "Please approve the UAC prompt or run from an Administrator terminal."
            )
            if sys.stderr:
                print("Error:", msg)
            _user32.MessageBoxW(None, msg, "PyWire — Administrator Required", 0x00000010)
            sys.exit(1)

        app = PyWireApp()
        app.mainloop()
    except SystemExit:
        raise
    except Exception:
        tb = traceback.format_exc()
        try:
            log_dir = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "PyWire")
            os.makedirs(log_dir, exist_ok=True)
            log_path = os.path.join(log_dir, "crash.log")
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(f"\n--- {datetime.now().isoformat()} ---\n{tb}\n")
        except Exception:
            log_path = ""
        _user32.MessageBoxW(
            None,
            f"PyWire encountered an unexpected error:\n\n{tb[:900]}"
            + (f"\n\nFull log: {log_path}" if log_path else ""),
            "PyWire — Startup Error",
            0x00000010,
        )
        sys.exit(1)
