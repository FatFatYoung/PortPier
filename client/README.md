# PortPier Mapping Client (Cross-platform Web Edition)

Standalone, headless TCP port mapping client with a built-in Flask + Waitress web management console and independent HTML pages under `pages/`.

## Quick Start

### Requirements
- Python 3.10+
- Dependencies: `pip install -r requirements.txt` (`flask`, `waitress`)

### Run

- **Windows (Formal Installer)**: Run `portpier_client_setup.exe` to install into `%SystemDrive%\PortPierClient`.
  - Registers logon auto-start task (`PortPierClient`), adds a system tray icon, and creates **1 Desktop shortcut + 1 Start Menu shortcut** (`PortPier Client.lnk`).
  - Automatically loads your preferred UI language (`client_config.json` `ui_lang` → `installer_lang.txt` → Windows `GetUserDefaultUILanguage()`).
  - Emits `uninstall.exe` in the install folder: double-clicking it loads the same preferred language (with a live `English / Chinese` toggle button), stops the client, removes auto-start and all Desktop/Start Menu shortcuts, displays a topmost completion dialog, and cleans up the install folder automatically.
  - Standalone EXE: double-click `portpier_client.exe` directly without installing.
- **Linux / macOS (Standalone Package or Source)**:
  ```bash
  python3 main.py --no-open
  ```
  Open `http://127.0.0.1:28764/` (default credentials `admin` / `admin`, forced password change on first login).

### Built-in Web Console Features
- **Connection Settings & Mapping Rules** — Relay server host/port/client ID/token/TLS (enable, custom CA PEM, skip verify, max packet size) with poll-safe dirty-state protection, automatic reconnection, and per-rule Visitor IP Injection (`none`, spoof-proof `http` headers, or `proxy_v2` PROXY Protocol v2)
- **Runtime Log & Visitor Log** — Separated daily archives under `logs/` with history-safe view-only clear cursors (clearing the UI view never deletes archived files on disk)
- **Online Visitors & Traffic Curves** — Hourly/daily charts; Online Visitors counts only rules with Visitor IP Injection enabled, while Traffic counts all mapped rules

### CLI Options
- `--host <addr>` — Web console bind address (default: `127.0.0.1` in `local` mode, `0.0.0.0` otherwise)
- `--port <port>` — Web console port (default: `28764`)
- `--no-open` — Do not auto-open browser
- `--data-dir <path>` — Directory for `client_config.json`, `client_rules.json`, `client_admin.db`, and `logs/`
- `--auto-connect` — Connect to the relay server immediately on startup
- `--autostart` — Silent background auto-start mode (no browser popup, tray active on Windows)
- `--stop` — Stop running client instance cleanly
- `--install` / `--uninstall` — Register or remove Windows auto-start task and shortcuts

### Linux systemd & macOS launchd
- Linux: see `portpier-client.service` for a ready-to-use `systemd` unit template.
- macOS: standalone `portpier-client-macos.tar.gz` package includes `launchd` template support.
