"""
PortPier Server standalone Web Admin Console (Flask + Waitress).
All HTML pages live as independent files under server/pages/ — zero HTML embedded in Python.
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

from flask import Flask, g, jsonify, redirect, render_template, request, make_response

import certgen
import common as cmn
import server_i18n as i18n
from server_engine import RelayServerEngine

VERSION = '2.0.0.0'
DEFAULT_CONFIG = {
    'version': VERSION,
    'ui_lang': 'zh',
    'web_port': 28763,
    'admin_mode': 'local',  # local / lan / internet
    'session_hours': 12,
    'control_port': 8024,
    'control_reach_mode': 'internet',  # intranet / lan / internet
    'default_port_reach_mode': 'internet',
    'port_policies': {},
    'global_port_range': '1000-65535',
    'client_ip_whitelist': '',
    'client_ip_blacklist': '',
    'visitor_ip_whitelist': '',
    'visitor_ip_blacklist': '',
    'visitor_redirect_url': '',
    'trusted_proxies': '',
    'tls_enabled': False,
    'tls_cert_mode': 'manual',  # auto / manual
    'tls_certfile': '',
    'tls_keyfile': '',
    'max_packet_size': 1048576,
    'firewall': {'mode': 'off', 'blacklist': [], 'whitelist': []},
    'auto_start_server': True,
}


def hash_secret(password: str, salt: str = None, iterations: int = 200000):
    """PBKDF2-SHA256 password/token hashing."""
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


class ServerWebApp:
    """Encapsulates config, SQLite auth/clients, RelayServerEngine, and Flask app."""

    def __init__(self, data_dir: str, pages_dir: str = None):
        self.data_dir = os.path.abspath(data_dir)
        os.makedirs(self.data_dir, exist_ok=True)
        self.src_dir = os.path.dirname(os.path.abspath(__file__))
        self.pages_dir = pages_dir or _resolve_pages_dir()
        self.config_path = os.path.join(self.data_dir, 'config.json')
        self.db_path = os.path.join(self.data_dir, 'server.db')
        self.log_dir = os.path.join(self.data_dir, 'logs')
        self.allowed_clients_legacy = os.path.join(self.data_dir, 'allowed_clients.json')
        self._cfg_lock = threading.RLock()
        self._cfg_cache = {'mtime': None, 'cfg': None}
        self._fail_log = {}

        self._ensure_config()
        self._init_db()
        self.engine = RelayServerEngine(
            data_dir=self.data_dir,
            get_config_fn=self.load_config,
            load_clients_fn=self.load_clients_dict,
            verify_secret_fn=verify_secret,
            get_client_allowed_ports_fn=self.get_client_allowed_ports,
            lang_fn=lambda: self.load_config().get('ui_lang', 'zh'),
        )

        self.app = Flask(__name__, template_folder=self.pages_dir)
        self.app.config['JSON_AS_ASCII'] = False
        self._waitress_server = None
        self._register_routes()

    def _ensure_config(self):
        with self._cfg_lock:
            if not os.path.isfile(self.config_path):
                cfg = dict(DEFAULT_CONFIG)
                self.save_config(cfg)

    def load_config(self) -> dict:
        with self._cfg_lock:
            mtime = os.stat(self.config_path).st_mtime if os.path.isfile(self.config_path) else None
            if self._cfg_cache['cfg'] is None or self._cfg_cache['mtime'] != mtime:
                cfg = dict(DEFAULT_CONFIG)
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
        conn.execute("""
            CREATE TABLE IF NOT EXISTS relay_clients (
                client_id TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                allowed_ports TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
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
        # Migrate legacy allowed_clients.json if table is empty
        if os.path.isfile(self.allowed_clients_legacy):
            n_rc = conn.execute('SELECT COUNT(*) AS n FROM relay_clients').fetchone()['n']
            if n_rc == 0:
                try:
                    legacy = json.load(open(self.allowed_clients_legacy, 'r', encoding='utf-8'))
                    if isinstance(legacy, dict):
                        now = int(time.time())
                        for cid, info in legacy.items():
                            if isinstance(info, dict) and info.get('salt') and info.get('token_hash'):
                                ap = info.get('allowed_ports', '')
                                if isinstance(ap, list):
                                    ap = ','.join(str(x) for x in ap)
                                conn.execute(
                                    'INSERT OR IGNORE INTO relay_clients(client_id, salt, token_hash, allowed_ports, enabled, created_at) '
                                    'VALUES (?,?,?,?,?,?)',
                                    (str(cid), str(info['salt']), str(info['token_hash']), str(ap or ''), 1, now),
                                )
                except Exception:
                    pass
        conn.commit()
        conn.close()

    def load_clients_dict(self) -> dict:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute('SELECT client_id, salt, token_hash, allowed_ports, enabled FROM relay_clients').fetchall()
            out = {}
            for r in rows:
                out[r['client_id']] = {
                    'salt': r['salt'],
                    'token_hash': r['token_hash'],
                    'allowed_ports': r['allowed_ports'] or '',
                    'enabled': bool(r['enabled']),
                }
            return out
        finally:
            conn.close()

    def get_client_allowed_ports(self, client_id: str) -> str:
        clients = self.load_clients_dict()
        info = clients.get(client_id) or {}
        ap = info.get('allowed_ports')
        if ap:
            return str(ap)
        cfg = self.load_config()
        return str(cfg.get('global_port_range') or '')

    def _lang(self) -> str:
        return self.load_config().get('ui_lang', 'zh')

    def _T(self, zh: str, en: str) -> str:
        return zh if self._lang() == 'zh' else en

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
        local_ip = ''
        try:
            local_ip = (request.host or '').split(':')[0]
        except Exception:
            pass
        return cmn.source_allowed(ip, mode, local_ip)

    def _require_admin(self):
        cfg = self.load_config()
        if not self._admin_reach_ok(cfg):
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_forbidden_reach')), 403)
        token = request.cookies.get('pp_srv_token', '')
        if not token:
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_unauthorized')), 401)
        db = self._get_db()
        row = db.execute(
            'SELECT username, expires_at FROM admin_sessions WHERE token=?',
            (token,),
        ).fetchone()
        now = int(time.time())
        if not row or int(row['expires_at']) < now:
            if row:
                db.execute('DELETE FROM admin_sessions WHERE token=?', (token,))
                db.commit()
            return None, (jsonify(ok=False, error=i18n.t(self._lang(), 'err_unauthorized')), 401)
        db.execute('UPDATE admin_sessions SET expires_at=? WHERE token=?', (now + int(cfg.get('session_hours', 12)) * 3600, token))
        db.commit()
        return row['username'], None

    def _audit(self, action: str, ok: bool = True, target: str = '', detail: str = '', reason: str = '', user: str = ''):
        self.engine.runtime_logger.write(
            'AUDIT action=%s user=%s target=%s ok=%s reason=%s detail=%s ip=%s' % (
                action, user or '-', target or '-', ok, reason or '-', detail or '-', self._client_ip()
            ),
            'info' if ok else 'warning',
        )

    def _require_admin_pw(self, db, username: str, pw: str) -> bool:
        row = db.execute('SELECT salt, password_hash FROM admin_users WHERE username=?', (username,)).fetchone()
        return bool(row and verify_secret(pw or '', row['salt'], row['password_hash']))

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
            token = request.cookies.get('pp_srv_token', '')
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
                'admin.html',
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
                self._audit('login', ok=False, user=username, reason='rate_limited')
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_rate_limited')), 429
            db = self._get_db()
            row = db.execute('SELECT * FROM admin_users WHERE username=?', (username,)).fetchone()
            if not row or not verify_secret(password, row['salt'], row['password_hash']):
                self._record_fail(fkey)
                self._audit('login', ok=False, user=username, reason='bad_credentials')
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_invalid_creds')), 401

            # Single active session per admin account (same security model as PortFleet)
            now = int(time.time())
            active = db.execute(
                'SELECT client_ip FROM admin_sessions WHERE username=? AND expires_at>=?',
                (username, now),
            ).fetchone()
            if active and active['client_ip'] and active['client_ip'] != cip and not ipaddress.ip_address(cip).is_loopback:
                self._audit('login', ok=False, user=username, reason='already_online_elsewhere')
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_already_online')), 403

            token = secrets.token_hex(32)
            secs = int(cfg.get('session_hours', 12)) * 3600
            db.execute('DELETE FROM admin_sessions WHERE username=?', (username,))
            db.execute(
                'INSERT INTO admin_sessions(token, username, client_ip, user_agent, expires_at) VALUES (?,?,?,?,?)',
                (token, username, cip, (request.headers.get('User-Agent') or '')[:200], now + secs),
            )
            db.commit()
            self._audit('login', ok=True, user=username)
            resp = make_response(jsonify(ok=True, must_change=bool(row['must_change_password'])))
            resp.set_cookie('pp_srv_token', token, max_age=secs, httponly=True, samesite='Lax', path='/')
            return resp

        @self.app.route('/api/logout', methods=['POST'])
        def api_logout():
            token = request.cookies.get('pp_srv_token', '')
            if token:
                db = self._get_db()
                db.execute('DELETE FROM admin_sessions WHERE token=?', (token,))
                db.commit()
            resp = make_response(jsonify(ok=True))
            resp.set_cookie('pp_srv_token', '', max_age=0, path='/')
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
            if not self._require_admin_pw(db, user, old_pw):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_admin_pw_wrong')), 403
            salt, h = hash_secret(new_pw)
            db.execute('UPDATE admin_users SET salt=?, password_hash=?, must_change_password=0 WHERE username=?', (salt, h, user))
            db.execute('DELETE FROM admin_sessions WHERE username=?', (user,))
            db.commit()
            self._audit('self_pw_change', ok=True, user=user)
            resp = make_response(jsonify(ok=True))
            resp.set_cookie('pp_srv_token', '', max_age=0, path='/')
            return resp

        @self.app.route('/api/state', methods=['GET'])
        def api_state():
            user, err = self._require_admin()
            if err:
                return err
            cfg = self.load_config()
            db = self._get_db()
            clients_rows = db.execute(
                'SELECT client_id, allowed_ports, enabled, created_at FROM relay_clients ORDER BY client_id'
            ).fetchall()
            snap = self.engine.snapshot()
            online_map = {c['client_id']: c for c in snap['online_clients']}
            clients = []
            for r in clients_rows:
                cid = r['client_id']
                oc = online_map.get(cid)
                clients.append({
                    'client_id': cid,
                    'allowed_ports': r['allowed_ports'] or cfg.get('global_port_range', ''),
                    'enabled': bool(r['enabled']),
                    'online': bool(oc),
                    'ip': oc['ip'] if oc else '',
                    'port': oc['port'] if oc else 0,
                    'connected_at': oc['connected_at'] if oc else '',
                    'active_streams': oc['active_streams'] if oc else 0,
                    'rules': len(oc['rules']) if oc else 0,
                })
            return jsonify(
                ok=True,
                version=VERSION,
                username=user,
                lang=cfg.get('ui_lang', 'zh'),
                admin_mode=cfg.get('admin_mode', 'local'),
                config=cfg,
                relay_server_status=snap,
                clients=clients,
            )

        @self.app.route('/api/server', methods=['POST'])
        def api_server_ctrl():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            action = str(data.get('action') or '').strip()
            if action == 'start':
                port = int(data.get('control_port') or self.load_config().get('control_port', 8024))
                ok, msg = self.engine.start(control_port=port)
                self._audit('server_start', ok=ok, target=str(port), detail=msg, user=user)
                return jsonify(ok=ok, message=msg, relay_server_status=self.engine.snapshot()), (200 if ok else 400)
            if action == 'stop':
                ok, msg = self.engine.stop()
                self._audit('server_stop', ok=ok, detail=msg, user=user)
                return jsonify(ok=ok, message=msg, relay_server_status=self.engine.snapshot())
            if action == 'kick':
                cid = str(data.get('client_id') or '').strip()
                ok = self.engine.kick_client(cid)
                self._audit('client_kick', ok=ok, target=cid, user=user)
                return jsonify(ok=ok, relay_server_status=self.engine.snapshot()), (200 if ok else 404)
            return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400

        @self.app.route('/api/clients', methods=['POST'])
        def api_clients():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            action = str(data.get('action') or '').strip()
            cid = str(data.get('client_id') or '').strip()
            ap = str(data.get('allowed_ports') or '').strip()
            db = self._get_db()

            if action == 'add':
                tok = str(data.get('token') or '').strip() or secrets.token_urlsafe(24)
                if not cid:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                exists = db.execute('SELECT 1 FROM relay_clients WHERE client_id=?', (cid,)).fetchone()
                if exists:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_client_exists')), 400
                salt, h = hash_secret(tok)
                db.execute(
                    'INSERT INTO relay_clients(client_id, salt, token_hash, allowed_ports, enabled, created_at) '
                    'VALUES (?,?,?,?,1,?)',
                    (cid, salt, h, ap, int(time.time())),
                )
                db.commit()
                self._audit('client_add', ok=True, target=cid, user=user)
                return jsonify(ok=True, client_id=cid, token=tok)
            if action == 'update':
                row = db.execute('SELECT 1 FROM relay_clients WHERE client_id=?', (cid,)).fetchone()
                if not row:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_client_not_found')), 404
                db.execute('UPDATE relay_clients SET allowed_ports=? WHERE client_id=?', (ap, cid))
                tok = str(data.get('token') or '').strip()
                if tok:
                    salt, h = hash_secret(tok)
                    db.execute('UPDATE relay_clients SET salt=?, token_hash=? WHERE client_id=?', (salt, h, cid))
                db.commit()
                self._audit('client_update', ok=True, target=cid, user=user)
                return jsonify(ok=True, client_id=cid, token=tok)
            if action == 'reset_token':
                row = db.execute('SELECT 1 FROM relay_clients WHERE client_id=?', (cid,)).fetchone()
                if not row:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_client_not_found')), 404
                tok = secrets.token_urlsafe(24)
                salt, h = hash_secret(tok)
                db.execute('UPDATE relay_clients SET salt=?, token_hash=? WHERE client_id=?', (salt, h, cid))
                db.commit()
                self._audit('client_reset_token', ok=True, target=cid, user=user)
                return jsonify(ok=True, client_id=cid, token=tok)
            if action == 'toggle':
                row = db.execute('SELECT enabled FROM relay_clients WHERE client_id=?', (cid,)).fetchone()
                if not row:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_client_not_found')), 404
                new_en = 0 if int(row['enabled']) else 1
                db.execute('UPDATE relay_clients SET enabled=? WHERE client_id=?', (new_en, cid))
                db.commit()
                if not new_en:
                    self.engine.kick_client(cid)
                self._audit('client_toggle', ok=True, target=cid, detail='enabled=' + str(bool(new_en)), user=user)
                return jsonify(ok=True, enabled=bool(new_en))
            if action == 'del':
                pw = str(data.get('admin_password') or '')
                if not self._require_admin_pw(db, user, pw):
                    self._audit('client_del', ok=False, target=cid, reason='pw_confirm_failed', user=user)
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_admin_pw_wrong')), 403
                self.engine.kick_client(cid)
                db.execute('DELETE FROM relay_clients WHERE client_id=?', (cid,))
                db.commit()
                self._audit('client_del', ok=True, target=cid, user=user)
                return jsonify(ok=True)
            return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400

        @self.app.route('/api/settings', methods=['POST'])
        def api_settings():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            cfg = self.load_config()
            was_running = self.engine.is_running()
            old_port = int(cfg.get('control_port', 8024))
            old_tls = bool(cfg.get('tls_enabled', False))
            old_cert = str(cfg.get('tls_certfile') or '')
            old_key = str(cfg.get('tls_keyfile') or '')

            if 'control_port' in data:
                try:
                    p = int(data['control_port'])
                    if not (1 <= p <= 65535) or p == int(cfg.get('web_port', 28763)):
                        raise ValueError
                except (TypeError, ValueError):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['control_port'] = p
            if 'control_reach_mode' in data:
                m = str(data['control_reach_mode']).strip().lower()
                if m not in ('intranet', 'lan', 'internet'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['control_reach_mode'] = m
            if 'default_port_reach_mode' in data:
                m = str(data['default_port_reach_mode']).strip().lower()
                if m not in ('intranet', 'lan', 'internet'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['default_port_reach_mode'] = m
            if 'global_port_range' in data:
                cfg['global_port_range'] = str(data['global_port_range'] or '').strip()
            for k in ('client_ip_whitelist', 'client_ip_blacklist',
                      'visitor_ip_whitelist', 'visitor_ip_blacklist',
                      'visitor_redirect_url', 'trusted_proxies'):
                if k in data:
                    cfg[k] = str(data[k] or '').strip()
            if 'max_packet_size' in data:
                try:
                    mp = int(data['max_packet_size'])
                    if mp < 4096 or mp > 16 * 1024 * 1024:
                        raise ValueError
                    cfg['max_packet_size'] = mp
                except Exception:
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
            if 'admin_mode' in data:
                m = str(data['admin_mode']).strip().lower()
                if m not in ('local', 'lan', 'internet'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['admin_mode'] = m
            if 'firewall' in data and isinstance(data['firewall'], dict):
                fw = data['firewall']
                fm = str(fw.get('mode') or 'off').strip().lower()
                if fm not in ('off', 'blacklist', 'whitelist'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['firewall'] = {
                    'mode': fm,
                    'blacklist': [str(x).strip() for x in (fw.get('blacklist') or []) if str(x).strip()],
                    'whitelist': [str(x).strip() for x in (fw.get('whitelist') or []) if str(x).strip()],
                }
            if 'port_policies' in data and isinstance(data['port_policies'], dict):
                cfg['port_policies'] = data['port_policies']
            if 'tls_enabled' in data:
                cfg['tls_enabled'] = bool(data['tls_enabled'])
            if 'tls_cert_mode' in data:
                cm = str(data['tls_cert_mode']).strip().lower()
                if cm not in ('auto', 'manual'):
                    return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
                cfg['tls_cert_mode'] = cm
            if 'tls_certfile' in data:
                cfg['tls_certfile'] = str(data['tls_certfile'] or '').strip()
            if 'tls_keyfile' in data:
                cfg['tls_keyfile'] = str(data['tls_keyfile'] or '').strip()

            if cfg.get('tls_enabled') and cfg.get('tls_cert_mode') == 'auto':
                cert_dir = os.path.join(self.data_dir, 'certs')
                cf = os.path.join(cert_dir, 'server.crt')
                kf = os.path.join(cert_dir, 'server.key')
                certgen.ensure_self_signed_cert(cf, kf, common_name='PortPier Server')
                cfg['tls_certfile'] = cf
                cfg['tls_keyfile'] = kf

            self.save_config(cfg)
            restarted = False
            if was_running and (
                old_port != int(cfg.get('control_port', 8024))
                or old_tls != bool(cfg.get('tls_enabled', False))
                or old_cert != str(cfg.get('tls_certfile') or '')
                or old_key != str(cfg.get('tls_keyfile') or '')
            ):
                self.engine.stop()
                ok, msg = self.engine.start(control_port=int(cfg.get('control_port', 8024)))
                if not ok:
                    return jsonify(ok=False, error=msg), 400
                restarted = True
            self._audit('settings_save', ok=True, detail='restarted=' + str(restarted), user=user)
            return jsonify(ok=True, restarted=restarted, config=cfg, relay_server_status=self.engine.snapshot())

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
            self._audit('runtime_log_clear_ui', ok=True, target=d, user=user)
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
            allowed = [r for r in rows if r.get('action') == 'allow']
            blocked = [r for r in rows if r.get('action') != 'allow']
            return jsonify(ok=True, date=day, today=today, dates=dates, allowed=allowed, blocked=blocked)

        @self.app.route('/api/logs/visitors/clear', methods=['POST'])
        def api_logs_visitors_clear():
            user, err = self._require_admin()
            if err:
                return err
            data = request.get_json(force=True, silent=True) or {}
            d = str(data.get('date') or '').strip() or time.strftime('%Y-%m-%d')
            if not re.match(r'^\d{4}-\d{2}-\d{2}$', d):
                return jsonify(ok=False, error=i18n.t(self._lang(), 'err_bad_params')), 400
            self._audit('visitor_log_clear_ui', ok=True, target=d, user=user)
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
            res = self.engine.visitor_logger.aggregate(
                start, end,
                uv_filter=lambda r: r.get('action') == 'allow',
                hits_filter=lambda r: r.get('action') == 'allow',
            )
            return jsonify(res)

        @self.app.route('/api/firewall/logs', methods=['GET'])
        def api_firewall_logs():
            user, err = self._require_admin()
            if err:
                return err
            return jsonify(cmn.read_system_firewall_logs())

        @self.app.route('/api/firewall/enable', methods=['POST'])
        def api_firewall_enable():
            user, err = self._require_admin()
            if err:
                return err
            ok, msg = cmn.enable_system_firewall_logging()
            self._audit('firewall_log_enable', ok=ok, detail=msg, user=user)
            return jsonify(ok=ok, message=msg, info=cmn.detect_firewall_backend()), (200 if ok else 400)

        @self.app.route('/api/platform', methods=['GET'])
        def api_platform():
            user, err = self._require_admin()
            if err:
                return err
            return jsonify(ok=True, platform=cmn.detect_firewall_backend())

    def stop_web(self):
        try:
            self.engine.stop()
        except Exception:
            pass
        if self._waitress_server is not None:
            try:
                self._waitress_server.shutdown()
            except Exception:
                pass

    def _bind_waitress(self, bind_host: str, preferred_port: int):
        """Actually bind and listen on preferred port (default 28763); if occupied (e.g. server & client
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
                srv = create_server(self.app, sockets=[sock], threads=8)
                return srv, actual_port
            except OSError as e:
                last_err = e
                try:
                    sock.close()
                except Exception:
                    pass
        raise last_err

    def run(self, host: str = None, port: int = None, auto_start: bool = True, on_ready=None):
        cfg = self.load_config()
        bind_host = host or ('127.0.0.1' if cfg.get('admin_mode', 'local') == 'local' else '0.0.0.0')
        bind_port = int(port or cfg.get('web_port', 28763))
        self._waitress_server, actual_port = self._bind_waitress(bind_host, bind_port)
        if auto_start and cfg.get('auto_start_server', True):
            self.engine.start(control_port=int(cfg.get('control_port', 8024)))
        print('[PortPier Server v%s] Web console listening on http://%s:%d (OS: %s)' % (
            VERSION, bind_host, actual_port, cmn.detect_os_family(),
        ))
        if on_ready is not None:
            try:
                on_ready(actual_port)
            except Exception:
                pass
        self._waitress_server.run()
