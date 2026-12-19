"""
PortPier shared protocol module.

Packet format: [stream_id:uint32][data_len:uint32][data]
Also provides TLS context builders for the control/data channel.
"""
import ipaddress
import socket
import struct
import ssl
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# 协议常量
HEADER_FORMAT = '!II'  # 两个无符号整型: stream_id, data_len
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# 单包声明长度硬上限。正常发送方按 <=64KiB 分块读写；对端声明超过上限
# 即视为协议违规并断开连接，防止恶意声明超大长度耗尽内存。
MAX_PACKET_SIZE = 1024 * 1024

# 每条流的有界数据队列深度（块数）：消费慢时形成背压，避免无界积压内存。
STREAM_QUEUE_MAXSIZE = 64

# PROXY Protocol (v1 文本 / v2 二进制) 常量
PROXY_V1_PREFIX = b'PROXY '
PROXY_V2_SIG = b'\r\n\r\n\x00\r\nQUIT\n'
PROXY_V1_MAX_LEN = 107
PROXY_V2_MAX_ADDR_LEN = 4096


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


def parse_proxy_protocol(data: bytes, peer_ip: str, trusted: bool = True):
    """解析 PROXY Protocol (v1 文本 / v2 二进制) 头部。

    Args:
        data: 新连接收到的初始字节流
        peer_ip: TCP 对端 IP
        trusted: 是否信任来自该对端的 PROXY 头

    Returns:
        (status, visitor_ip, payload)
        - ('parsed', real_ip, remaining_bytes): 成功解析并剥离 PROXY 头
        - ('need_more', peer_ip, data): 头部尚未收齐，需继续读取
        - ('none', peer_ip, data): 非 PROXY 头或对端不可信，原样返回
    """
    fallback_ip = normalize_ip(peer_ip) or 'unknown'
    if not trusted or not data:
        return 'none', fallback_ip, data

    # ---------- PROXY Protocol v2（12 字节二进制魔数开头） ----------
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

        # 0x11 = AF_INET + STREAM, 0x12 = AF_INET + DGRAM
        if fam in (0x11, 0x12):
            if addr_len < 12:
                return 'none', fallback_ip, data
            src_ip = socket.inet_ntop(socket.AF_INET, data[16:20])
            return 'parsed', src_ip, payload
        # 0x21 = AF_INET6 + STREAM, 0x22 = AF_INET6 + DGRAM
        if fam in (0x21, 0x22):
            if addr_len < 36:
                return 'none', fallback_ip, data
            raw_ip = socket.inet_ntop(socket.AF_INET6, data[16:32])
            return 'parsed', normalize_ip(raw_ip), payload
        if fam == 0x00:
            return 'parsed', fallback_ip, payload
        return 'none', fallback_ip, data

    # ---------- PROXY Protocol v1（"PROXY ...\r\n"） ----------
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


def encode_packet(stream_id: int, data: bytes) -> bytes:
    """将数据编码成数据包格式: stream_id + data_len + data"""
    return struct.pack(HEADER_FORMAT, stream_id, len(data)) + data


def decode_packet(data: bytes, max_len: int = MAX_PACKET_SIZE):
    """从数据中解码出 stream_id, data, 和剩余数据（可能不完整）。

    数据不完整时返回 (None, None, data)；声明长度超过 MAX_PACKET_SIZE 时
    抛出 ValueError（调用方应断开该连接）。
    """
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
    """从配置读取单包长度上限（max_packet_size，字节）。

    缺失或无效时回退默认 MAX_PACKET_SIZE（1 MiB）。
    """
    cfg = cfg or {}
    try:
        v = int(cfg.get('max_packet_size', MAX_PACKET_SIZE))
        if v < 1:
            raise ValueError
        return v
    except (TypeError, ValueError):
        return MAX_PACKET_SIZE


def build_server_ssl_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    """构建控制通道服务端 TLS 上下文。

    缺少证书/私钥配置时直接抛错，绝不静默降级为明文。
    """
    if not certfile or not keyfile:
        raise ValueError("TLS enabled but tls_certfile / tls_keyfile is not configured")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def build_client_ssl_context(ca_file: str = '', insecure_skip_verify: bool = False) -> ssl.SSLContext:
    """构建隧道客户端 TLS 上下文。

    默认校验服务端证书（系统 CA + 可选 ca_file）；
    insecure_skip_verify 需显式开启：传输仍加密，但不验证对端身份。
    """
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    if insecure_skip_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx
