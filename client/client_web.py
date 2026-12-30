"""
PortPier Mapping Client standalone Web Admin Console (Flask + Waitress).
All HTML pages live as independent files under client/pages/ — zero HTML embedded in Python.
"""
import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time

from flask import Flask, g, jsonify, render_template, make_response, request

import common as cmn
import client_i18n as i18n
from client_engine import MappingClientEngine

VERSION = '2.0.0.0'
DEFAULT_CLIENT_CONFIG = {
    'version': VERSION,
    'ui_lang': 'zh',
    'web_port': 28764,
    'admin_mode': 'local',  # local / lan / internet
    'session_hours': 12,
    'server_host': '127.0.0.1',
    'server_port': 8024,
    'client_id': 'my-client',
    'token': '',
    'tls_enabled': False,
    'tls_ca_file': '',
    'tls_insecure_skip_verify': False,
    'max_packet_size': 1048576,
    'auto_connect': False,
}


def hash_secret(password: str, salt: str = None, iterations: int = 200000):
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), iterations)
    return salt, dk.hex()


def verify_secret(password: str, salt: str, expected_hash: str) -> bool:
    if not salt or not expected_hash:
        return False
    try:
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), 200000)
        return secrets.compare_digest(dk.hex(), expected_hash)
    except Exception:
        return False


def _resolve_pages_dir() -> str:
    """Resolve independent HTML pages directory: prefer external sibling pages/ if present, else bundled pages/."""
    if getattr(sys, 'frozen', False):
        ext_pages = os.path.join(os.path.dirname(os.path.abspath(sys.executable)), 'pages')
        if os.path.isdir(ext_pages):
            return ext_pages
        meipass = getattr(sys, '_MEIPASS', '')
        if meipass:
            bundled = os.path.join(meipass, 'pages')
            if os.path.isdir(bundled):
                return bundled
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pages')


class ClientWebApp:
    """Encapsulates client config, rules, admin auth DB, MappingClientEngine, and Flask app."""

    def __init__(self, data_dir: str, pages_dir: str = None):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.src_dir = os.path.dirname(os.path.abspath(__file__))
        self.pages_dir = pages_dir or _resolve_pages_dir()
        self.config_path = os.path.join(self.data_dir, 'client_config.json')
        self.rules_path = os.path.join(self.data_dir, 'client_rules.json')
        self.db_path = os.path.join(self.data_dir, 'client_admin.db')
        self._cfg_lock = threading.RLock()
        self._cfg_cache = {'mtime': None, 'cfg': None}
        self._fail_log = {}

        self._ensure_files()
        self._init_db()
        self.engine = MappingClientEngine(
            data_dir=self.data_dir,
            get_config_fn=self.load_config,
            get_rules_fn=self.load_rules,
            save_rules_fn=self.save_rules,
            lang_fn=lambda: self.load_config().get('ui_lang', 'zh'),
        )

        self.app = Flask(__name__, template_folder=self.pages_dir)
        self.app.config['JSON_AS_ASCII'] = False
        self._waitress_server = None
        self._register_routes()

    def _ensure_files(self):
        with self._cfg_lock:
            if not os.path.isfile(self.config_path):
                self.save_config(dict(DEFAULT_CLIENT_CONFIG))
            if not os.path.isfile(self.rules_path):
                self.save_rules([])

    def load_config(self) -> dict:
        with self._cfg_lock:
            mtime = os.stat(self.config_path).st_mtime if os.path.isfile(self.config_path) else None
            if self._cfg_cache['cfg'] is None or self._cfg_cache['mtime'] != mtime:
                cfg = dict(DEFAULT_CLIENT_CONFIG)
                if os.path.isfile(self.config_path):
                    try:
                        with open(self.config_path, 'r', encoding='utf-8') as f:
                            loaded = json.load(f)
                        if isinstance(loaded, dict):
                            cfg.update(loaded)
                    except Exception:
                        pass
                self._cfg_cache['cfg'] = cfg
                self._cfg_cache['mtime'] = mtime
            return json.loads(json.dumps(self._cfg_cache['cfg']))

    def save_config(self, cfg: dict):
        with self._cfg_lock:
            tmp = self.config_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.config_path)
            self._cfg_cache['mtime'] = os.stat(self.config_path).st_mtime
            self._cfg_cache['cfg'] = json.loads(json.dumps(cfg))

    def load_rules(self) -> list:
        with self._cfg_lock:
            if not os.path.isfile(self.rules_path):
                return []
            try:
                data = json.load(open(self.rules_path, 'r', encoding='utf-8'))
                if not isinstance(data, list):
                    return []
                out = []
                for r in data:
                    if not isinstance(r, dict):
                        continue
                    m = str(r.get('inject_ip') or 'none').strip().lower()
                    out.append({
                        'public_port': int(r.get('public_port') or 0),
                        'target_host': str(r.get('target_host') or '127.0.0.1').strip(),
                        'target_port': int(r.get('target_port') or 80),
                        'inject_ip': m if m in ('none', 'http', 'proxy_v2') else 'none',
                    })
                return out
            except Exception:
                return []

    def save_rules(self, rules: list):
        with self._cfg_lock:
            clean = []
            for r in rules:
                m = str(r.get('inject_ip') or 'none').strip().lower()
                clean.append({
                    'public_port': int(r['public_port']),
                    'target_host': str(r.get('target_host') or '127.0.0.1').strip(),
                    'target_port': int(r.get('target_port') or 80),
                    'inject_ip': m if m in ('none', 'http', 'proxy_v2') else 'none',
                })
            tmp = self.rules_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(clean, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.rules_path)

    def _get_db(self):
        if 'db' not in g:
            conn = sqlite3.connect(self.db_path, timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA journal_mode=WAL')
            g.db = conn
        return g.db

    def _close_db(self, _exc=None):
        db = g.pop('db', None)
        if db is not None:
            db.close()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admin_users (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                must_change_password INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)
        cur = conn.execute('SELECT COUNT(*) AS n FROM admin_users').fetchone()
        if cur['n'] == 0:
            salt, h = hash_secret('admin')
            conn.execute(
                'INSERT INTO admin_users(username, salt, password_hash, must_change_password, created_at) '
                'VALUES (?,?,?,?,?)',
                ('admin', salt, h, 1, int(time.time())),
            )
        conn.commit()
        conn.close()

    def _lang(self) -> str:
        return self.load_config().get('ui_lang', 'zh')

    def _fail_limited(self, key: str) -> bool:
        now = time.time()
        arr = [t for t in self._fail_log.get(key, []) if now - t < 300]
        self._fail_log[key] = arr
        return len(arr) >= 5

    def _record_fail(self, key: str):
        now = time.time()
        arr = [t for t in self._fail_log.get(key, []) if now - t < 300]
        arr.append(now)
        self._fail_log[key] = arr

    def _client_ip(self) -> str:
        ip = cmn.normalize_ip(request.remote_addr or '')
        if cmn.is_trusted_proxy(ip):
            xff = (request.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
            xri = (request.headers.get('X-Real-Ip') or '').strip()
            if xff:
                return cmn.normalize_ip(xff)
            if xri:
                return cmn.normalize_ip(xri)
        return ip or '127.0.0.1'

    def _admin_reach_ok(self, cfg: dict) -> bool:
        mode = str(cfg.get('admin_mode') or 'local').strip().lower()
        ip = cmn.normalize_ip(request.remote_addr or '')
        try:
            local_ip = (request.host or '').split(':')[0]
        except Exception:
            local_ip = ''
        return cmn.source_allowed(ip, mode, local_ip)

    def _require_admin(self):
        cfg = self.load_config()
        if not self._admin_reach_ok(cfg):
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_forbidden_reach')), 403)
        token = request.cookies.get('pp_cli_token', '')
        if not token:
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_unauthorized')), 401)
        db = self._get_db()
        row = db.execute('SELECT username, expires_at FROM admin_sessions WHERE token=?', (token,)).fetchone()
        now = int(time.time())
        if not row or int(row['expires_at']) < now:
            if row:
                db.execute('DELETE FROM admin_sessions WHERE token=?', (token,))
                db.commit()
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_unauthorized')), 401)
        db.execute('UPDATE admin_sessions SET expires_at=? WHERE token=?', (now + int(cfg.get('session_hours', 12)) * 3600, token))
        db.commit()
        return row['username'], None

    def _register_routes(self):
        self.app.teardown_appcontext(self._close_db)

        @self.app.after_request
        def _no_cache(resp):
            resp.headers['Cache-Control'] = 'no-store'
            resp.headers['X-Content-Type-Options'] = 'nosniff'
            return resp

        @self.app.route('/')
        def index():
            cfg = self.load_config()
            lang = cfg.get('ui_lang', 'zh')
            if not self._admin_reach_ok(cfg):
                return render_template('denied.html'), 403
            token = request.cookies.get('pp_cli_token', '')
            logged_in = False
            must_change = False
            if token:
                db = self._get_db()
                row = db.execute(
                    'SELECT s.username, u.must_change_password FROM admin_sessions s '
                    'JOIN admin_users u ON u.username = s.username WHERE s.token=? AND s.expires_at>=?',
                    (token, int(time.time())),
                ).fetchone()
                if row:
                    logged_in = True
                    must_change = bool(row['must_change_password'])
            if not logged_in:
                return render_template('login.html', VERSION=VERSION, LANG=lang)
            return render_template(
                'client.html',
                VERSION=VERSION,
                LANG=lang,
                LOGGED_IN='1',
                MUST_CHANGE='1' if must_change else '0',
            )

        @self.app.route('/pages/login.html')
        def pages_login():
            cfg = self.load_config()
            return render_template('login.html', VERSION=VERSION, LANG=cfg.get('ui_lang', 'zh'))

        @self.app.route('/favicon.ico')
        def favicon():
            return '', 204

        @self.app.route('/api/i18n', methods=['GET'])
        def api_i18n():
            return jsonify(ok=True, lang=self._lang(), ui=i18n.get_ui_i18n())

        @self.app.route('/api/lang', methods=['POST'])
        def api_lang():
            data = request.get_json(force=True, silent=True) or {}
            lang = data.get('lang', '')
            if lang not in ('zh', 'en'):
                return jsonify(ok=False, error='bad lang'), 400
            cfg = self.load_config()
            cfg['ui_lang'] = lang
            self.save_config(cfg)
            return jsonify(ok=True, lang=lang)

        @self.app.route('/api/login', methods=['POST'])
        def api_login():
            cfg = self.load_config()
            if not self._admin_reach_ok(cfg):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_forbidden_reach')), 403
            data = request.get_json(force=True, silent=True) or {}
            username = str(data.get('username') or '').strip()
            password = str(data.get('password') or '')
            cip = self._client_ip()
            fkey = 'login:' + cip + ':' + username
            if self._fail_limited(fkey):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_rate_limited')), 429
            db = self._get_db()
            row = db.execute('SELECT * FROM admin_users WHERE username=?', (username,)).fetchone()
            if not row or not verify_secret(password, row['salt'], row['password_hash']):
                self._record_fail(fkey)
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_invalid_creds')), 401

            now = int(time.time())
            active = db.execute(
                'SELECT client_ip FROM admin_sessions WHERE username=? AND expires_at>=?',
                (username, now),
            ).fetchone()
            if active and active['client_ip'] and active['client_ip'] != cip and not ipaddress.ip_address(cip).is_loopback:
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_already_online')), 403

            token = secrets.token_hex(32)
            secs = int(cfg.get('session_hours', 12)) * 3600
            db.execute('DELETE FROM admin_sessions WHERE username=?', (username,))
            db.execute(
                'INSERT INTO admin_sessions(token, username, client_ip, user_agent, expires_at) VALUES (?,?,?,?,?)',
                (token, username, cip, (request.headers.get('User-Agent') or '')[:200], now + secs),
            )
            db.commit()
            resp = make_response(jsonify(ok=True, must_change=bool(row['must_change_password'])))
            resp.set_cookie('pp_cli_token', token, max_age=secs, httponly=True, samesite='Lax', path='/')
            return resp

        @self.app.route('/api/logout', methods=['POST'])
        def api_logout():
            token = request.cookies.get('pp_cli_token', '')
            if token:
                db = self._get_db()
                db.execute('DELETE FROM admin_sessions WHERE token=?', (token,))
                db.commit()
            resp = make_response(jsonify(ok=True))
            resp.set_cookie('pp_cli_token', '', max_age=0, path='/')
            return resp

        @self.app.route('/api/password', methods=['POST'])
        def api_password():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            old_pw = str(data.get('old_password') or '')
            new_pw = str(data.get('new_password') or '')
            new_pw2 = str(data.get('new_password2') or '')
            if len(new_pw) < 4:
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_password_short')), 400
            if new_pw != new_pw2:
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_password_mismatch')), 400
            if new_pw == old_pw:
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_password_same')), 400
            db = self._get_db()
            row = db.execute('SELECT salt, password_hash FROM admin_users WHERE username=?', (user,)).fetchone()
            if not row or not verify_secret(old_pw, row['salt'], row['password_hash']):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_admin_pw_wrong')), 403
            salt, h = hash_secret(new_pw)
            db.execute('UPDATE admin_users SET salt=?, password_hash=?, must_change_password=0 WHERE username=?', (salt, h, user))
            db.execute('DELETE FROM admin_sessions WHERE username=?', (user,))
            db.commit()
            resp = make_response(jsonify(ok=True))
            resp.set_cookie('pp_cli_token', '', max_age=0, path='/')
            return resp

        @self.app.route('/api/state', methods=['GET'])
        def api_state():
            user, err = self._require_admin()
            if err:
                return err
            cfg = dict(self.load_config())
            token_set = bool(str(cfg.get('token') or '').strip())
            cfg['token'] = ''  # Never echo plaintext token in GET state
            return jsonify(
                ok=True,
                version=VERSION,
                username=user,
                lang=cfg.get('ui_lang', 'zh'),
                config=cfg,
                token_set=token_set,
                rules=self.load_rules(),
                status=self.engine.snapshot(),
                platform=cmn.detect_firewall_backend(),
            )

        @self.app.route('/api/config', methods=['POST'])
        def api_save_config():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            cfg = self.load_config()
            if 'server_host' in data:
                cfg['server_host'] = str(data['server_host'] or '').strip()
            if 'server_port' in data:
                try:
                    p = int(data['server_port'])
                    if not (1 <= p <= 65535):
                        raise ValueError
                except (TypeError, ValueError):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['server_port'] = p
            if 'client_id' in data:
                cfg['client_id'] = str(data['client_id'] or '').strip()
            if 'token' in data and str(data['token'] or '').strip():
                cfg['token'] = str(data['token']).strip()
            if 'clear_token' in data and data['clear_token']:
                cfg['token'] = ''
            if 'tls_enabled' in data:
                cfg['tls_enabled'] = bool(data['tls_enabled'])
            if 'tls_insecure_skip_verify' in data:
                cfg['tls_insecure_skip_verify'] = bool(data['tls_insecure_skip_verify'])
            if 'tls_ca_file' in data:
                cfg['tls_ca_file'] = str(data['tls_ca_file'] or '').strip()
            if 'max_packet_size' in data:
                try:
                    mp = int(data['max_packet_size'])
                    if mp < 4096 or mp > 16 * 1024 * 1024:
                        raise ValueError
                except (TypeError, ValueError):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['max_packet_size'] = mp
            if 'admin_mode' in data:
                m = str(data['admin_mode']).strip().lower()
                if m not in ('local', 'lan', 'internet'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['admin_mode'] = m
            self.save_config(cfg)
            return jsonify(ok=True, config=cfg, status=self.engine.snapshot())

        @self.app.route('/api/connection', methods=['POST'])
        def api_connection():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            action = str(data.get('action') or '').strip()
            if action == 'connect':
                ok, msg = self.engine.connect()
                return jsonify(ok=ok, message=msg, status=self.engine.snapshot()), (200 if ok else 400)
            if action == 'disconnect':
                self.engine.disconnect()
                return jsonify(ok=True, status=self.engine.snapshot())
            if action == 'reconnect':
                ok, msg = self.engine.reconnect_now()
                return jsonify(ok=ok, message=msg, status=self.engine.snapshot()), (200 if ok else 400)
            return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400

        @self.app.route('/api/rules', methods=['POST'])
        def api_rules():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            action = str(data.get('action') or '').strip()
            rules = self.load_rules()
            if action == 'add':
                try:
                    pub_port = int(data.get('public_port'))
                    target_port = int(data.get('target_port'))
                except (TypeError, ValueError):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_rule_port_invalid')), 400
                if not (1 <= pub_port <= 65535) or not (1 <= target_port <= 65535):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_rule_port_invalid')), 400
                target_host = str(data.get('target_host') or '').strip()
                if not target_host:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_target_invalid')), 400
                if any(int(r['public_port']) == pub_port for r in rules):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_rule_port_exists')), 400
                inj = str(data.get('inject_ip') or 'none').strip().lower()
                if inj not in ('none', 'http', 'proxy_v2'):
                    inj = 'none'
                rule = {
                    'public_port': pub_port,
                    'target_host': target_host,
                    'target_port': target_port,
                    'inject_ip': inj,
                }
                self.engine.add_rule(rule)
                return jsonify(ok=True, rules=self.load_rules())
            if action == 'del':
                pub_port = int(data.get('public_port') or 0)
                self.engine.remove_rule(pub_port)
                return jsonify(ok=True, rules=self.load_rules())
            return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400

        @self.app.route('/api/logs/runtime', methods=['GET'])
        def api_logs_runtime():
            user, err = self._require_admin()
            if err:
                return err
            date_s = str(request.args.get('date') or '').strip()
            try:
                lines = min(2000, max(50, int(request.args.get('lines') or 400)))
            except ValueError:
                lines = 400
            today = time.strftime('%Y-%m-%d')
            dates = self.engine.runtime_logger.list_dates()
            day, rows = self.engine.runtime_logger.read_day(date_s or today, max_lines=lines)
            return jsonify(ok=True, date=day, today=today, dates=dates, lines=rows)

        @self.app.route('/api/logs/runtime/clear', methods=['POST'])
        def api_logs_runtime_clear():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            d = str(data.get('date') or '').strip() or time.strftime('%Y-%m-%d')
            if not re.match(r'^\d{4}-\d{2}-\d{2}$', d):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
            return jsonify(ok=True, date=d)

        @self.app.route('/api/logs/visitors', methods=['GET'])
        def api_logs_visitors():
            user, err = self._require_admin()
            if err:
                return err
            date_s = str(request.args.get('date') or '').strip()
            try:
                lines = min(2000, max(50, int(request.args.get('lines') or 500)))
            except ValueError:
                lines = 500
            today = time.strftime('%Y-%m-%d')
            dates = self.engine.visitor_logger.list_dates()
            day, rows = self.engine.visitor_logger.read_day(date_s or today, max_lines=lines)
            return jsonify(ok=True, date=day, today=today, dates=dates, records=rows, count=len(rows))

        @self.app.route('/api/logs/visitors/clear', methods=['POST'])
        def api_logs_visitors_clear():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            d = str(data.get('date') or '').strip() or time.strftime('%Y-%m-%d')
            if not re.match(r'^\d{4}-\d{2}-\d{2}$', d):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
            return jsonify(ok=True, date=d)

        @self.app.route('/api/traffic', methods=['GET'])
        def api_traffic():
            user, err = self._require_admin()
            if err:
                return err
            try:
                start = datetime.date.fromisoformat(request.args.get('start', ''))
                end = datetime.date.fromisoformat(request.args.get('end', ''))
            except Exception:
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
            # Exact PortFleet alignment:
            # - Hits (访问量): ALL mapping rules (including 'none')
            # - UV (在线访客): ONLY rules with Visitor IP Injection enabled ('http' or 'proxy_v2')
            res = self.engine.visitor_logger.aggregate(
                start, end,
                uv_filter=lambda r: r.get('action') == 'allow' and str(r.get('inject_mode') or '').lower() in ('http', 'proxy_v2'),
                hits_filter=lambda r: r.get('action') == 'allow',
            )
            return jsonify(res)

    def stop_web(self):
        try:
            self.engine.disconnect()
        except Exception:
            pass
        if self._waitress_server is not None:
            try:
                self._waitress_server.shutdown()
            except Exception:
                pass

    def _bind_waitress(self, bind_host: str, preferred_port: int):
        """Actually bind and listen on preferred port (default 28764); if occupied (e.g. server & client
        on the same machine), automatically bind the next available port and hand the bound socket to Waitress."""
        from waitress import create_server
        candidates = [preferred_port] + [p for p in range(preferred_port + 1, preferred_port + 50)]
        last_err = None
        for p in candidates:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                # Do NOT set SO_REUSEADDR on Windows HTTP listener so port collisions fail immediately
                sock.bind((bind_host, p))
                sock.listen(128)
                actual_port = sock.getsockname()[1]
                srv = create_server(self.app, sockets=[sock], threads=6)
                return srv, actual_port
            except OSError as e:
                last_err = e
                try:
                    sock.close()
                except Exception:
                    pass
        raise last_err

    def run(self, host: str = None, port: int = None, auto_connect: bool = False, on_ready=None):
        cfg = self.load_config()
        bind_host = host or ('127.0.0.1' if cfg.get('admin_mode', 'local') == 'local' else '0.0.0.0')
        bind_port = int(port or cfg.get('web_port', 28764))
        self._waitress_server, actual_port = self._bind_waitress(bind_host, bind_port)
        self.engine.start_background(auto_connect=auto_connect or bool(cfg.get('auto_connect')))
        print('[PortPier Client v%s] Web console listening on http://%s:%d (OS: %s)' % (
            VERSION, bind_host, actual_port, cmn.detect_os_family(),
        ))
        if on_ready is not None:
            try:
                on_ready(actual_port)
            except Exception:
                pass
        self._waitress_server.run()
