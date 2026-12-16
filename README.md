# PyWire

A lightweight, **Cloudflare WARP-safe** Windows 11 network monitor and per-app firewall built with Python, inspired by GlassWire.

## Features

- **60 FPS Live Traffic Timeline:** Smooth sub-pixel scrolling area graph with eased Y-axis auto-scaling, Download/Upload curves, pause/resume toggle, and an interactive hover crosshair tooltip.
- **Persistent Daily & Monthly Usage Tracking:** Thread-safe SQLite database (`%LOCALAPPDATA%\PyWire\pywire_usage.db`, WAL mode) with **Session | Today | This Month** views, live header metric cards, sorting, and instant search filtering.
- **Connection Hostnames & IPs Inspector:** Click any application row to inspect its remote hostnames (asynchronously reverse-DNS resolved), IP addresses (click to copy), protocols/ports, and per-host traffic.
- **Per-App Alerts:** Notifies you via sleek in-app banners and native Windows tray toasts when a brand-new app accesses the internet for the first time or when an app exceeds your configurable daily data threshold.
- **One-Click Windows Firewall Blocking:** Block or unblock individual apps using native Windows Defender Firewall rules (`netsh advfirewall`), with Cloudflare WARP (`warp-svc.exe`) and core system processes permanently protected.
- **CSV Usage & Host Exports:** Export **Session**, **Today**, **This Month**, or per-app remote connection tables to Excel-ready UTF-8-BOM `.csv` files.
- **Native System Tray & Elevated Startup:** Isolated 64-bit Win32 `Shell_NotifyIconW` tray integration (zero `pystray` / global `ctypes` mutation), Start Menu shortcut with UAC elevation, and a **Boot at Startup** toggle via Windows Task Scheduler (`/rl HIGHEST`).

## Architecture & Cloudflare WARP Safety

PyWire uses WinDivert strictly in **passive sniff mode** (`pydivert.Flag.SNIFF`) with `not loopback and (tcp or udp)`. It never intercepts, drops, or re-injects packets and never touches `127.0.0.1` loopback traffic, keeping Cloudflare WARP's local DNS proxy online at all times.

## Requirements

- Windows 10 / 11 (64-bit)
- Python 3.10+
- Administrator privileges (required by WinDivert for passive packet capture)

## Installation & Usage

```powershell
git clone https://github.com/SunWukong2011/PyWire.git
cd PyWire
pip install -r requirements.txt
```

Run from an **Administrator** PowerShell / Command Prompt (or launch directly — PyWire will request UAC elevation automatically):

```powershell
python pywire.py
```

## Antivirus Notice (`WinDivert64.sys`)

Some antivirus suites (such as Kaspersky) classify `WinDivert64.sys` as `not-a-virus:RiskTool.Multi.WinDivert` because WinDivert is a dual-use packet-capture driver. If your antivirus interrupts PyWire, add an exclusion for the `pydivert` package folder in your antivirus settings.

## License

MIT License — see [LICENSE](LICENSE).
