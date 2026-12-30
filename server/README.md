# PortPier Relay Server (Cross-platform Web Edition)

Standalone, headless TCP relay server with a built-in web management console and independent HTML pages under `pages/`.

## Quick Start

### Requirements
- Python 3.10+
- Dependencies: `pip install -r requirements.txt` (`flask`, `waitress`, `cryptography`)

### Run
- **Windows**: Run `portpier_server_setup.exe` to install into `%SystemDrive%\PortPierServer` (registers auto-start, Desktop & Start Menu shortcuts, and system tray icon; web console at `http://127.0.0.1:28763/`).
- **Linux / macOS**:
```bash
python3 main.py --no-open
```
Open `http://127.0.0.1:28763/` (default admin credentials `admin` / `admin`, forced password change on first login).

### CLI Options
- `--host <addr>` — Web console bind address (default: `127.0.0.1` in `local` mode, `0.0.0.0` otherwise)
- `--port <port>` — Web console port (default: `28763`)
- `--no-open` — Do not auto-open browser
- `--data-dir <path>` — Directory for `config.json`, `server.db`, and `logs/`
- `--no-auto-start` — Start web console without auto-starting the relay listener
- `--autostart` — Silent background auto-start mode (no browser popup, tray active on Windows)
- `--stop` — Stop running server instance cleanly

### Linux systemd
See `portpier-server.service` for a ready-to-use systemd unit template.
