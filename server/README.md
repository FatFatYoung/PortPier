# PortPier Relay Server (Cross-platform Web Edition)

Standalone, headless TCP relay server with a built-in web management console and independent HTML pages under `pages/`.

## Quick Start

### Requirements
- Python 3.10+
- Dependencies: `pip install -r requirements.txt` (`flask`, `waitress`, `cryptography`)

### Run
```bash
python main.py --no-open
```
Open `http://127.0.0.1:9000/` (default admin credentials `admin` / `admin`, forced password change on first login).

### CLI Options
- `--host <addr>` — Web console bind address (default: `127.0.0.1` in `local` mode, `0.0.0.0` otherwise)
- `--port <port>` — Web console port (default: `9000`)
- `--no-open` — Do not auto-open browser
- `--data-dir <path>` — Directory for `config.json`, `server.db`, and `logs/`
- `--no-auto-start` — Start web console without auto-starting the relay listener

### Linux systemd
See `portpier-server.service` for a ready-to-use systemd unit template.
