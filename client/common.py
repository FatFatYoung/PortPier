"""
PortPier shared cross-platform protocol, policy, logging, and system-adaptation module.

Packet format: [stream_id:uint32][data_len:uint32][data]
Provides:
- Protocol framing & TLS context builders (100% v1 compatible)
- PROXY Protocol (v1/v2) parsing & v2 header encoding
- Spoof-proof HTTP visitor IP header injection & incremental Keep-Alive HTTP request parsing
- Cross-platform reach policy (local / lan / internet) & IPv4/IPv6 firewall rules
- Isolated daily runtime logs & JSONL visitor logs with history-safe UI clear cursors
- Automatic OS / privilege / firewall-backend detection (Windows / Linux / macOS)
"""
import datetime
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# 协议常量（保持与 v1 完全兼容）
HEADER_FORMAT = '!II'  # stream_id, data_len
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PACKET_SIZE = 1024 * 1024
STREAM_QUEUE_MAXSIZE = 64

# PROXY Protocol (v1 文本 / v2 二进制) 常量
PROXY_V1_PREFIX = b'PROXY '
PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'
PROXY_V1_MAX_LEN = 107
PROXY_V2_MAX_ADDR_LEN = 4096

# HTTP 解析常量
HTTP_METHODS = ('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ')
PROXY_IP_HEADERS = ('x-real-ip:', 'cf-connecting-ip:', 'true-client-ip:', 'x-forwarded-for:')
STRIPPED_PROXY_HEADERS = (
    b'x-forwarded-for:',
    b'x-real-ip:',
    b'cf-connecting-ip:',
    b'true-client-ip:',
    b'forwarded:',
)


# ==================== 基础网络与跨平台 Socket 辅助 ====================

def set_tcp_keepalive(sock, idle=60, interval=15, count=5):
    """跨平台开启 TCP Keepalive（Windows / Linux / macOS 全自动适配，绝不因缺常量崩溃）。"""
    if not sock:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except Exception:
        return
    if hasattr(socket, 'TCP_KEEPIDLE'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
        except Exception:
            pass
    if hasattr(socket, 'TCP_KEEPINTVL'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
        except Exception:
            pass
    if hasattr(socket, 'TCP_KEEPCNT'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
        except Exception:
            pass
    # macOS 部分版本使用 TCP_KEEPALIVE 替代 TCP_KEEPIDLE
    elif hasattr(socket, 'TCP_KEEPALIVE'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, idle)
        except Exception:
            pass


def normalize_ip(ip: str) -> str:
    """规范化 IP 地址字符串：去除空白/方括号，IPv4-mapped IPv6 转为 IPv4。"""
    if not ip:
        return ''
    s = str(ip).strip()
    if s.startswith('[') and s.endswith(']'):
        s = s[1:-1].strip()
    if s.lower().startswith('::ffff:'):
        try:
            return str(ipaddress.IPv4Address(s[7:]))
        except ValueError:
            pass
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return s


def parse_nets(entries):
    """将 IP / CIDR 列表解析为 ipaddress 网络对象列表。"""
    nets = []
    if not entries:
        return nets
    if isinstance(entries, str):
        entries = [x.strip() for x in re.split(r'[\s,;]+', entries) if x.strip()]
    for raw in entries:
        s = str(raw).strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            pass
    return nets


def ip_in_nets(ip: str, nets) -> bool:
    norm = normalize_ip(ip)
    if not norm or not nets:
        return False
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def is_ip_allowed(ip: str, whitelist='', blacklist='') -> bool:
    """兼容原 PortPier 的 IP 黑白名单判断（黑名单优先，支持逗号/空格分隔的 IP 与 CIDR）。"""
    norm = normalize_ip(ip)
    if not norm or norm == 'unknown':
        return False
    bl = parse_nets(blacklist)
    if bl and ip_in_nets(norm, bl):
        return False
    wl = parse_nets(whitelist)
    if wl and not ip_in_nets(norm, wl):
        return False
    return True


def is_trusted_proxy(ip: str, trusted_proxies='') -> bool:
    """判断对端 IP 是否属于可信前置代理（默认信任本机回环 127.0.0.1 / ::1）。"""
    norm = normalize_ip(ip)
    if not norm:
        return False
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    extra = parse_nets(trusted_proxies)
    return ip_in_nets(norm, extra)


def classify_source(ip: str, local_ip: str = '') -> str:
    """将来源 IP 分类为 'local' / 'lan' / 'internet'。"""
    norm = normalize_ip(ip)
    if not norm or norm == 'unknown':
        return 'internet'
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return 'internet'
    if addr.is_loopback:
        return 'local'
    if local_ip and normalize_ip(local_ip) == norm:
        return 'local'
    if addr.is_private or addr.is_link_local:
        return 'lan'
    return 'internet'


def source_allowed(ip: str, mode: str, local_ip: str = '') -> bool:
    """按 intranet / lan / internet 模式判断来源 IP 是否允许接入。"""
    m = (mode or 'internet').strip().lower()
    cls = classify_source(ip, local_ip)
    if m in ('intranet', 'local'):
        return cls == 'local'
    if m == 'lan':
        return cls in ('local', 'lan')
    return True


def firewall_decision(ip: str, mode: str, blacklist, whitelist) -> bool:
    """全局防火墙判定：返回 True 表示放行，False 表示拒绝。"""
    m = (mode or 'off').strip().lower()
    if m == 'blacklist':
        return not ip_in_nets(ip, parse_nets(blacklist))
    if m == 'whitelist':
        return ip_in_nets(ip, parse_nets(whitelist))
    return True


# ==================== 协议封包与 TLS ====================

def parse_proxy_protocol(data: bytes, peer_ip: str, trusted: bool = True):
    """解析 PROXY Protocol (v1 文本 / v2 二进制) 头部。"""
    fallback_ip = normalize_ip(peer_ip) or 'unknown'
    if not trusted or not data:
        return 'none', fallback_ip, data

    # PROXY Protocol v2
    if len(data) < len(PROXY_V2_SIG):
        if len(data) >= 5 and PROXY_V2_SIG.startswith(data):
            return 'need_more', fallback_ip, data
    elif data[:len(PROXY_V2_SIG)] == PROXY_V2_SIG:
        if len(data) < 16:
            return 'need_more', fallback_ip, data
        ver_cmd = data[12]
        ver = (ver_cmd & 0xF0) >> 4
        cmd = ver_cmd & 0x0F
        if ver != 2:
            return 'none', fallback_ip, data
        addr_len = struct.unpack('!H', data[14:16])[0]
        if addr_len > PROXY_V2_MAX_ADDR_LEN:
            return 'none', fallback_ip, data
        total_len = 16 + addr_len
        if len(data) < total_len:
            return 'need_more', fallback_ip, data

        fam = data[13]
        payload = data[total_len:]
        if cmd == 0x0:
            return 'parsed', fallback_ip, payload
        if cmd != 0x1:
            return 'none', fallback_ip, data
        if fam in (0x11, 0x12):
            if addr_len < 12:
                return 'none', fallback_ip, data
            src_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
            return 'parsed', src_ip, payload
        if fam in (0x21, 0x22):
            if addr_len < 36:
                return 'none', fallback_ip, data
            raw_ip = socket.inet_ntop(socket.AF_INET6, data[16:32])
            return 'parsed', normalize_ip(raw_ip), payload
        if fam == 0x00:
            return 'parsed', fallback_ip, payload
        return 'none', fallback_ip, data

    # PROXY Protocol v1
    if data.startswith(PROXY_V1_PREFIX):
        crlf_idx = data.find(b'\r\n')
        if crlf_idx == -1:
            if len(data) <= PROXY_V1_MAX_LEN:
                return 'need_more', fallback_ip, data
            return 'none', fallback_ip, data
        if crlf_idx > PROXY_V1_MAX_LEN:
            return 'none', fallback_ip, data
        try:
            line = data[:crlf_idx].decode('ascii')
        except UnicodeDecodeError:
            return 'none', fallback_ip, data

        parts = line.split(' ')
        payload = data[crlf_idx + 2:]
        if parts == ['PROXY', 'UNKNOWN']:
            return 'parsed', fallback_ip, payload
        if len(parts) == 6 and parts[0] == 'PROXY' and parts[1] in ('TCP4', 'TCP6'):
            try:
                if parts[1] == 'TCP4':
                    src_obj = ipaddress.IPv4Address(parts[2])
                    ipaddress.IPv4Address(parts[3])
                else:
                    src_obj = ipaddress.IPv6Address(parts[2])
                    ipaddress.IPv6Address(parts[3])
                src_port = int(parts[4])
                dst_port = int(parts[5])
                if 0 <= src_port <= 65535 and 0 <= dst_port <= 65535:
                    return 'parsed', normalize_ip(str(src_obj)), payload
            except ValueError:
                return 'none', fallback_ip, data
        return 'none', fallback_ip, data

    return 'none', fallback_ip, data


def build_proxy_v2_header(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> bytes:
    """构造 HAProxy PROXY Protocol v2 二进制头（用于向支持 PROXY v2 的本地目标注入真实访客 IP）。"""
    try:
        s_addr = ipaddress.ip_address(normalize_ip(src_ip))
        d_addr = ipaddress.ip_address(normalize_ip(dst_ip))
    except ValueError:
        return b''
    sp = int(src_port or 0) & 0xFFFF
    dp = int(dst_port or 0) & 0xFFFF
    if s_addr.version == 4 and d_addr.version == 4:
        fam = 0x11
        body = s_addr.packed + d_addr.packed + struct.pack('!HH', sp, dp)
    elif s_addr.version == 6 and d_addr.version == 6:
        fam = 0x21
        body = s_addr.packed + d_addr.packed + struct.pack('!HH', sp, dp)
    else:
        return b''
    ver_cmd = 0x21  # version 2, PROXY command
    return PROXY_V2_SIG + struct.pack('!BBH', ver_cmd, fam, len(body)) + body


def encode_packet(stream_id: int, data: bytes) -> bytes:
    """编码数据包: [stream_id:uint32][data_len:uint32][data]"""
    return struct.pack(HEADER_FORMAT, stream_id, len(data)) + data


def decode_packet(data: bytes, max_len: int = MAX_PACKET_SIZE):
    """解码数据包，不完整返回 (None, None, data)。"""
    if len(data) < HEADER_SIZE:
        return None, None, data
    stream_id, data_len = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
    if data_len > max_len:
        raise ValueError("packet too large: %d bytes (limit %d)" % (data_len, max_len))
    if len(data) < HEADER_SIZE + data_len:
        return None, None, data
    packet_data = data[HEADER_SIZE:HEADER_SIZE + data_len]
    remaining = data[HEADER_SIZE + data_len:]
    return stream_id, packet_data, remaining


def get_max_packet_size(cfg) -> int:
    cfg = cfg or {}
    try:
        v = int(cfg.get('max_packet_size', MAX_PACKET_SIZE))
        if v < 1:
            raise ValueError
        return v
    except (TypeError, ValueError):
        return MAX_PACKET_SIZE


def build_server_ssl_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    if not certfile or not keyfile:
        raise ValueError("TLS enabled but tls_certfile / tls_keyfile is not configured")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def build_client_ssl_context(ca_file: str = '', insecure_skip_verify: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    if insecure_skip_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


# ==================== HTTP 解析与防伪造访客 IP 头注入 ====================

def _valid_ip_or_empty(raw: str) -> str:
    s = str(raw or '').strip()
    if not s:
        return ''
    return normalize_ip(s)


def resolve_visitor_ip(peer_ip: str, first_data: bytes, trusted_proxies='') -> str:
    """从直连 IP 与可信前置代理的 HTTP 头解析真实访客 IP。"""
    peer_norm = normalize_ip(peer_ip) or 'unknown'
    if not first_data:
        return peer_norm
    if not is_trusted_proxy(peer_norm, trusted_proxies):
        return peer_norm
    try:
        text = first_data.decode('utf-8', errors='ignore')
        if not text.startswith(HTTP_METHODS):
            return peer_norm
        headers = {}
        for line in text.split('\r\n')[1:]:
            if not line:
                break
            colon = line.find(':')
            if colon > 0:
                key = line[:colon].strip().lower() + ':'
                if key in PROXY_IP_HEADERS and key not in headers:
                    headers[key] = line[colon + 1:].strip()
        for header_key in PROXY_IP_HEADERS:
            val = headers.get(header_key, '')
            if not val:
                continue
            if header_key == 'x-forwarded-for:':
                for hop in val.split(','):
                    ip_val = _valid_ip_or_empty(hop)
                    if ip_val:
                        return ip_val
            else:
                ip_val = _valid_ip_or_empty(val)
                if ip_val:
                    return ip_val
    except Exception:
        pass
    return peer_norm


def parse_http_request_info(data: bytes):
    """从首个数据包提取 (method, host, path)，非 HTTP 返回 ('', '', '')。"""
    if not data:
        return '', '', ''
    try:
        text = data.decode('utf-8', errors='ignore')
        if not text.startswith(HTTP_METHODS):
            return '', '', ''
        lines = text.split('\r\n')
        parts = lines[0].split(' ')
        if len(parts) < 2:
            return '', '', ''
        method, path = parts[0], parts[1]
        host = ''
        for line in lines[1:]:
            if not line:
                break
            if line.lower().startswith('host:'):
                host = line.split(':', 1)[1].strip()
        return method, host, path
    except Exception:
        return '', '', ''


def inject_http_visitor_ip(data: bytes, visitor_ip: str) -> bytes:
    """若为明文 HTTP 请求，剥离客户端伪造的代理头并写入真实 X-Real-Ip / X-Forwarded-For。"""
    ip_norm = normalize_ip(visitor_ip)
    if not data or not ip_norm:
        return data
    if not any(data.startswith(m.encode('ascii')) for m in HTTP_METHODS):
        return data
    sep = b'\r\n\r\n'
    idx = data.find(sep)
    if idx == -1:
        # 头部尚未收全时原样透传，防止截断破坏协议
        return data
    head_bytes = data[:idx]
    body_bytes = data[idx:]
    lines = head_bytes.split(b'\r\n')
    if not lines:
        return data
    req_line = lines[0]
    new_lines = [req_line]
    for ln in lines[1:]:
        ll = ln.lower()
        if any(ll.startswith(h) for h in STRIPPED_PROXY_HEADERS):
            continue
        new_lines.append(ln)
    ip_ascii = ip_norm.encode('ascii')
    new_lines.append(b'X-Real-Ip: ' + ip_ascii)
    new_lines.append(b'X-Forwarded-For: ' + ip_ascii)
    return b'\r\n'.join(new_lines) + body_bytes


class HttpRequestStreamParser:
    """零侵入增量 HTTP/1.x 请求解析器（支持 Keep-Alive 长连接多次请求，遇非 HTTP 自动静默停用）。"""

    def __init__(self, peer_ip: str, trusted_proxies='', trusted: bool = False, max_header_bytes: int = 32768):
        self.peer_ip = normalize_ip(peer_ip) or 'unknown'
        self.trusted_proxies = trusted_proxies or ''
        self.trusted = bool(trusted)
        self.max_header_bytes = max_header_bytes
        self.enabled = True
        self._buf = b''

    def feed(self, chunk: bytes):
        """喂入一段数据流，返回解析出的请求字典列表 [{client_ip, method, host, path}]。"""
        if not self.enabled or not chunk:
            return []
        self._buf += chunk
        entries = []
        while self.enabled and self._buf:
            if len(self._buf) < 4:
                if not any(m.encode('ascii').startswith(self._buf) for m in HTTP_METHODS):
                    self.enabled = False
                    self._buf = b''
                break
            if not any(self._buf.startswith(m.encode('ascii')) for m in HTTP_METHODS):
                self.enabled = False
                self._buf = b''
                break
            sep = self._buf.find(b'\r\n\r\n')
            if sep == -1:
                if len(self._buf) > self.max_header_bytes:
                    self.enabled = False
                    self._buf = b''
                break
            head_bytes = self._buf[:sep]
            raw_req = self._buf[:sep + 4]
            # Keep-Alive 完整体：尽量按 Content-Length 跳过请求体后再解析下一个请求
            try:
                head_text = head_bytes.decode('utf-8', errors='ignore')
                lines = head_text.split('\r\n')
                parts = lines[0].split(' ')
                method, path = (parts[0], parts[1]) if len(parts) >= 2 else ('', '')
                host = ''
                content_len = 0
                for line in lines[1:]:
                    colon = line.find(':')
                    if colon > 0:
                        k = line[:colon].strip().lower()
                        v = line[colon + 1:].strip()
                        if k == 'host':
                            host = v
                        elif k == 'content-length':
                            try:
                                content_len = max(0, int(v))
                            except ValueError:
                                content_len = 0
                total_needed = sep + 4 + content_len
                if len(self._buf) < total_needed:
                    if len(self._buf) > self.max_header_bytes:
                        self.enabled = False
                        self._buf = b''
                    break
                client_ip = (
                    resolve_visitor_ip(self.peer_ip, raw_req, self.trusted_proxies)
                    if self.trusted else self.peer_ip
                )
                entries.append({
                    'client_ip': client_ip,
                    'method': method,
                    'host': host,
                    'path': path,
                })
                self._buf = self._buf[total_needed:]
            except Exception:
                self.enabled = False
                self._buf = b''
                break
        return entries


# ==================== 独立按天日志与视图游标（与 PortFleet 一致，清空绝不删本地文件） ====================

_LOG_LOCK = threading.RLock()


class DailyRuntimeLogger:
    """线程安全的按天运行日志写入器：logs/<prefix>-YYYY-MM-DD.log。"""

    def __init__(self, log_dir: str, prefix: str):
        self.log_dir = log_dir
        self.prefix = prefix

    def path_for(self, date_str: str = '') -> str:
        day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
        return os.path.join(self.log_dir, '%s-%s.log' % (self.prefix, day))

    def write(self, message: str, level: str = 'info'):
        now_str = time.strftime('%Y-%m-%d %H:%M:%S')
        day = now_str[:10]
        lvl = str(level or 'info').upper()
        line = '%s [%s] %s\n' % (now_str, lvl, str(message).rstrip())
        with _LOG_LOCK:
            os.makedirs(self.log_dir, exist_ok=True)
            with open(self.path_for(day), 'a', encoding='utf-8', errors='replace') as f:
                f.write(line)

    def list_dates(self):
        found = {time.strftime('%Y-%m-%d')}
        pat = re.compile(r'^' + re.escape(self.prefix) + r'-(\d{4}-\d{2}-\d{2})\.log$')
        try:
            if os.path.isdir(self.log_dir):
                for fn in os.listdir(self.log_dir):
                    m = pat.match(fn)
                    if m:
                        found.add(m.group(1))
        except OSError:
            pass
        return sorted(found, reverse=True)

    def read_day(self, date_str: str = '', max_lines: int = 500):
        day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', day):
            return day, []
        path = self.path_for(day)
        if not os.path.isfile(path):
            return day, []
        try:
            with _LOG_LOCK:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    lines = [ln.rstrip('\r\n') for ln in f if ln.strip()]
            if max_lines and len(lines) > max_lines:
                lines = lines[-max_lines:]
            return day, lines
        except OSError:
            return day, []


class VisitorLogStore:
    """独立按天 JSONL 访客日志存储：logs/<prefix>-YYYY-MM-DD.log（与运行日志完全隔离）。"""

    def __init__(self, log_dir: str, prefix: str):
        self.log_dir = log_dir
        self.prefix = prefix

    def path_for(self, date_str: str = '') -> str:
        day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
        return os.path.join(self.log_dir, '%s-%s.log' % (self.prefix, day))

    def append(self, record: dict):
        now_str = time.strftime('%Y-%m-%d %H:%M:%S')
        day = now_str[:10]
        entry = dict(record or {})
        entry.pop('ts', None)
        ordered = {'ts': now_str}
        ordered.update(entry)
        line = json.dumps(ordered, ensure_ascii=False, separators=(',', ':')) + '\n'
        with _LOG_LOCK:
            os.makedirs(self.log_dir, exist_ok=True)
            with open(self.path_for(day), 'a', encoding='utf-8', errors='replace') as f:
                f.write(line)

    def list_dates(self):
        found = {time.strftime('%Y-%m-%d')}
        pat = re.compile(r'^' + re.escape(self.prefix) + r'-(\d{4}-\d{2}-\d{2})\.log$')
        try:
            if os.path.isdir(self.log_dir):
                for fn in os.listdir(self.log_dir):
                    m = pat.match(fn)
                    if m:
                        found.add(m.group(1))
        except OSError:
            pass
        return sorted(found, reverse=True)

    def read_day(self, date_str: str = '', max_lines: int = 500):
        day = str(date_str or '').strip() or time.strftime('%Y-%m-%d')
        if not re.match(r'^\d{4}-\d{2}-\d{2}$', day):
            return day, []
        path = self.path_for(day)
        if not os.path.isfile(path):
            return day, []
        records = []
        try:
            with _LOG_LOCK:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    for raw in f:
                        s = raw.strip()
                        if not s:
                            continue
                        try:
                            obj = json.loads(s)
                        except Exception:
                            continue
                        if isinstance(obj, dict):
                            records.append(obj)
            if max_lines and len(records) > max_lines:
                records = records[-max_lines:]
        except OSError:
            pass
        return day, records

    def aggregate(self, start_date: datetime.date, end_date: datetime.date,
                  uv_filter=None, hits_filter=None, max_days: int = 180):
        """按小时(单日)或按天(多日)聚合访问量(hits)与在线访客(uv)。"""
        if start_date > end_date:
            start_date, end_date = end_date, start_date
        if (end_date - start_date).days > max_days:
            start_date = end_date - datetime.timedelta(days=max_days)

        def _parse_hour(ts_str):
            try:
                if len(ts_str) >= 13 and ts_str[10] in (' ', 'T'):
                    hh = int(ts_str[11:13])
                    if 0 <= hh < 24:
                        return hh
            except Exception:
                pass
            return None

        if start_date == end_date:
            hits = [0] * 24
            uvs = [set() for _ in range(24)]
            _, rows = self.read_day(start_date.isoformat(), max_lines=0)
            for row in rows:
                if not isinstance(row, dict):
                    continue
                hh = _parse_hour(str(row.get('ts') or ''))
                if hh is None:
                    continue
                if hits_filter is None or hits_filter(row):
                    hits[hh] += 1
                if uv_filter is None or uv_filter(row):
                    ip = str(row.get('ip') or '').strip()
                    if ip:
                        uvs[hh].add(ip)
            return {
                'ok': True,
                'granularity': 'hour',
                'days': ['%02d:00' % h for h in range(24)],
                'hits': hits,
                'uv': [len(s) for s in uvs],
            }

        days, hits, uv = [], [], []
        d = start_date
        while d <= end_date:
            day_s = d.isoformat()
            days.append(day_s)
            n, ips = 0, set()
            _, rows = self.read_day(day_s, max_lines=0)
            for row in rows:
                if not isinstance(row, dict):
                    continue
                if hits_filter is None or hits_filter(row):
                    n += 1
                if uv_filter is None or uv_filter(row):
                    ip = str(row.get('ip') or '').strip()
                    if ip:
                        ips.add(ip)
            hits.append(n)
            uv.append(len(ips))
            d += datetime.timedelta(days=1)
        return {
            'ok': True,
            'granularity': 'day',
            'days': days,
            'hits': hits,
            'uv': uv,
        }


def vis_entry_key(entry) -> str:
    if not isinstance(entry, dict):
        return ''
    return '|'.join([
        str(entry.get('ts') or ''),
        str(entry.get('action') or ''),
        str(entry.get('ip') or ''),
        str(entry.get('port') or ''),
        str(entry.get('public_port') or ''),
        str(entry.get('path') or ''),
        str(entry.get('reason') or ''),
        str(entry.get('inject_mode') or ''),
    ])


def build_vis_clear_cursor(allowed_records, blocked_records):
    """构建访客日志界面清空游标（绝不删除本地日志文件，且按放行/拦截各自维护游标防诈尸）。"""
    al = allowed_records or []
    bl = blocked_records or []
    la = al[-1] if al else None
    lb = bl[-1] if bl else None
    return {
        'allowed': {'count': len(al), 'lastKey': vis_entry_key(la), 'lastTs': (la or {}).get('ts', '')},
        'blocked': {'count': len(bl), 'lastKey': vis_entry_key(lb), 'lastTs': (lb or {}).get('ts', '')},
    }


def apply_vis_clear_cursor_list(records, cur_entry):
    """根据单日列表视图游标过滤出清空后的新增记录。"""
    rows = records or []
    if not isinstance(cur_entry, dict) or not cur_entry:
        return rows
    cnt = int(cur_entry.get('count') or 0)
    lkey = cur_entry.get('lastKey') or ''
    lts = cur_entry.get('lastTs') or ''
    if cnt <= 0 and not lkey:
        return rows
    if not rows:
        return []
    if cnt > 0 and len(rows) >= cnt and (not lkey or vis_entry_key(rows[cnt - 1]) == lkey):
        return rows[cnt:]
    if lkey:
        for i in range(len(rows) - 1, -1, -1):
            if vis_entry_key(rows[i]) == lkey:
                return rows[i + 1:]
    if lts:
        return [r for r in rows if str(r.get('ts') or '') > lts]
    return []


def apply_vis_clear_cursor(allowed_records, blocked_records, cursor):
    if not isinstance(cursor, dict) or not cursor:
        return allowed_records or [], blocked_records or []
    al = apply_vis_clear_cursor_list(allowed_records, cursor.get('allowed'))
    bl = apply_vis_clear_cursor_list(blocked_records, cursor.get('blocked'))
    return al, bl


# ==================== 系统自探测与跨平台防火墙日志自动适配 ====================

def detect_os_family(sys_platform: str = None) -> str:
    p = (sys_platform if sys_platform is not None else sys.platform).lower()
    if p.startswith('win'):
        return 'windows'
    if p == 'darwin':
        return 'macos'
    if p.startswith('linux'):
        return 'linux'
    return p or 'unknown'


def is_elevated_privilege() -> bool:
    """自动检测当前进程是否具备管理员 / root 权限。"""
    fam = detect_os_family()
    if fam == 'windows':
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    if fam in ('linux', 'macos'):
        try:
            return os.geteuid() == 0
        except Exception:
            return False
    return False


def detect_firewall_backend(sys_platform: str = None) -> dict:
    """自动探测当前系统对应的防火墙后端与日志能力，用户零手动配置。"""
    fam = detect_os_family(sys_platform)
    elevated = is_elevated_privilege() if sys_platform is None else False

    if fam == 'windows':
        fw_log = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'LogFiles', 'Firewall', 'pfirewall.log')
        return {
            'os': 'windows',
            'os_name': 'Windows',
            'elevated': elevated,
            'backend': 'windows_advfirewall',
            'backend_name': 'Windows Defender Firewall',
            'can_read_allow': True,
            'can_read_drop': True,
            'can_enable_via_cmd': True,
            'log_path': fw_log,
            'note_zh': '已自动适配 Windows 防火墙日志（ALLOW / DROP）。',
            'note_en': 'Auto-adapted to Windows Firewall logging (ALLOW / DROP).',
        }

    if fam == 'linux':
        backend = 'none'
        backend_name = 'Linux (none detected)'
        log_path = ''
        if shutil.which('ufw'):
            backend = 'ufw'
            backend_name = 'UFW'
            for cand in ('/var/log/ufw.log', '/var/log/kern.log', '/var/log/syslog'):
                if os.path.isfile(cand) and os.access(cand, os.R_OK):
                    log_path = cand
                    break
        elif shutil.which('firewall-cmd'):
            backend = 'firewalld'
            backend_name = 'firewalld'
        elif shutil.which('nft'):
            backend = 'nftables'
            backend_name = 'nftables'
        elif shutil.which('iptables'):
            backend = 'iptables'
            backend_name = 'iptables'
        if not log_path:
            for cand in ('/var/log/kern.log', '/var/log/syslog', '/var/log/messages'):
                if os.path.isfile(cand) and os.access(cand, os.R_OK):
                    log_path = cand
                    break
        return {
            'os': 'linux',
            'os_name': 'Linux',
            'elevated': elevated,
            'backend': backend,
            'backend_name': backend_name,
            'can_read_allow': True,
            'can_read_drop': True,
            'can_enable_via_cmd': elevated and backend in ('ufw', 'firewalld', 'nftables', 'iptables'),
            'log_path': log_path,
            'note_zh': '已自动适配 Linux 防火墙（%s），优先解析内核日志；放行与拦截明细亦自动由应用层同步记录。' % backend_name,
            'note_en': 'Auto-adapted to Linux firewall (%s); parses kernel logs alongside built-in application-layer logs.' % backend_name,
        }

    if fam == 'macos':
        has_pf = shutil.which('pfctl') is not None
        pf_log = '/var/log/pflog'
        return {
            'os': 'macos',
            'os_name': 'macOS',
            'elevated': elevated,
            'backend': 'pf' if has_pf else 'none',
            'backend_name': 'macOS pf' if has_pf else 'macOS Firewall',
            'can_read_allow': False,
            'can_read_drop': has_pf,
            'can_enable_via_cmd': False,
            'log_path': pf_log,
            'note_zh': '已自动适配 macOS 防火墙（pf）：系统级仅自动读取 pf 拦截日志（需 sudo 权限），放行明细由应用层自动提供。',
            'note_en': 'Auto-adapted to macOS firewall (pf): reads pf drop logs (requires sudo); allowed traffic is provided automatically by application logs.',
        }

    return {
        'os': fam,
        'os_name': platform.system() or fam,
        'elevated': elevated,
        'backend': 'none',
        'backend_name': 'Generic',
        'can_read_allow': False,
        'can_read_drop': False,
        'can_enable_via_cmd': False,
        'log_path': '',
        'note_zh': '当前系统已自动启用应用层访问与拦截日志。',
        'note_en': 'Application-layer allow/deny logs are active automatically on this platform.',
    }


_PF_LINE_RE = re.compile(
    r'(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}).*?\b(ALLOW|DROP|BLOCK|REJECT)\b.*?'
    r'SRC=([0-9a-fA-F:.]+)\s+DST=([0-9a-fA-F:.]+).*?(?:SPT=(\d+)\s+DPT=(\d+))',
    re.I,
)
_PF_COMPACT_RE = re.compile(
    r'(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(ALLOW|DROP|OPEN|CLOSE)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)',
    re.I,
)


def read_system_firewall_logs(sys_platform: str = None, max_lines: int = 500):
    """按探测到的操作系统自动读取并解析系统防火墙日志为统一的 {'allowed': [...], 'blocked': [...], 'info': {...}}。"""
    info = detect_firewall_backend(sys_platform)
    fam = info['os']
    allowed, blocked = [], []

    if fam == 'windows':
        path = info.get('log_path') or ''
        if path and os.path.isfile(path):
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    raw_lines = f.readlines()[-max_lines:]
                for line in raw_lines:
                    s = line.strip()
                    if not s or s.startswith('#'):
                        continue
                    p = s.split()
                    if len(p) < 8:
                        continue
                    act = p[2].upper()
                    item = {
                        'ts': '%s %s' % (p[0], p[1]),
                        'action': act,
                        'protocol': p[3],
                        'src_ip': p[4],
                        'dst_ip': p[5],
                        'src_port': p[6],
                        'dst_port': p[7],
                        'raw': s,
                    }
                    if act == 'DROP':
                        blocked.append(item)
                    elif act == 'ALLOW':
                        allowed.append(item)
            except OSError as e:
                info['read_error'] = str(e)
    elif fam == 'linux':
        lines = []
        lp = info.get('log_path') or ''
        if lp and os.path.isfile(lp) and os.access(lp, os.R_OK):
            try:
                with open(lp, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()[-max_lines * 2:]
            except OSError:
                lines = []
        elif shutil.which('journalctl'):
            try:
                r = subprocess.run(['journalctl', '-k', '-n', str(max_lines), '--no-pager'],
                                   capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    lines = r.stdout.splitlines()
            except Exception:
                lines = []
        for line in lines:
            s = line.strip()
            if not s:
                continue
            m = _PF_LINE_RE.search(s)
            if m:
                act = m.group(3).upper()
                item = {
                    'ts': '%s %s' % (m.group(1), m.group(2)),
                    'action': act,
                    'protocol': 'TCP',
                    'src_ip': m.group(4),
                    'dst_ip': m.group(5),
                    'src_port': m.group(6) or '-',
                    'dst_port': m.group(7) or '-',
                    'raw': s,
                }
                if act in ('DROP', 'BLOCK', 'REJECT'):
                    blocked.append(item)
                elif act == 'ALLOW':
                    allowed.append(item)
    elif fam == 'macos':
        pf_log = info.get('log_path') or '/var/log/pflog'
        if os.path.isfile(pf_log) and os.access(pf_log, os.R_OK) and shutil.which('tcpdump'):
            try:
                r = subprocess.run(['tcpdump', '-n', '-tt', '-r', pf_log],
                                   capture_output=True, text=True, timeout=5)
                for line in r.stdout.splitlines()[-max_lines:]:
                    s = line.strip()
                    if s:
                        blocked.append({
                            'ts': time.strftime('%Y-%m-%d %H:%M:%S'),
                            'action': 'BLOCK',
                            'protocol': 'IP',
                            'src_ip': '-',
                            'dst_ip': '-',
                            'src_port': '-',
                            'dst_port': '-',
                            'raw': s,
                        })
            except Exception as e:
                info['read_error'] = str(e)
        elif not info.get('elevated'):
            info['read_error'] = 'permission_required'

    return {
        'ok': True,
        'info': info,
        'allowed': allowed[-max_lines:],
        'blocked': blocked[-max_lines:],
    }


def enable_system_firewall_logging(sys_platform: str = None):
    """按探测到的系统自动开启防火墙日志（零手动命令）。"""
    info = detect_firewall_backend(sys_platform)
    fam = info['os']
    if fam == 'windows':
        path = info['log_path']
        try:
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'droppedconnections', 'enable'],
                           capture_output=True, text=True, check=True)
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'allowedconnections', 'enable'],
                           capture_output=True, text=True, check=True)
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'filename', path],
                           capture_output=True, text=True, check=True)
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'maxfilesize', '32767'],
                           capture_output=True, text=True, check=True)
            return True, path
        except Exception as e:
            return False, str(e)
    if fam == 'linux':
        if not info.get('elevated'):
            return False, 'root_required'
        b = info.get('backend')
        try:
            if b == 'ufw':
                subprocess.run(['ufw', 'logging', 'on', 'low'], capture_output=True, text=True, check=True)
                return True, info.get('log_path') or 'journalctl -k'
            if b == 'firewalld':
                subprocess.run(['firewall-cmd', '--set-log-denied=all'], capture_output=True, text=True, check=True)
                return True, 'journalctl -k'
            return True, info.get('log_path') or 'journalctl -k'
        except Exception as e:
            return False, str(e)
    return False, 'not_supported_on_' + fam
