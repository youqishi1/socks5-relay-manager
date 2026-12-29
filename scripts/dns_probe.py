"""One on-demand DNS sample through a node's authenticated local SOCKS port."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import time

from exit_dns import ENDPOINTS
from manager import Error, recv

TIMEOUT = 5
COUNTRIES = {
    'br': '巴西', 'us': '美国', 'cn': '中国', 'hk': '中国香港', 'tw': '中国台湾',
    'jp': '日本', 'sg': '新加坡', 'kr': '韩国', 'ca': '加拿大', 'mx': '墨西哥',
    'gb': '英国', 'fr': '法国', 'de': '德国', 'nl': '荷兰', 'au': '澳大利亚',
    'in': '印度', 'ar': '阿根廷', 'cl': '智利', 'co': '哥伦比亚', 'ru': '俄罗斯',
    'es': '西班牙', 'it': '意大利', 'id': '印度尼西亚', 'vn': '越南', 'th': '泰国',
}


def read_response(conn, limit):
    with conn.getresponse() as resp:
        if resp.status != 200:
            raise ValueError()
        payload = resp.read(limit + 1)
        if len(payload) > limit:
            raise ValueError()
        return payload


def api(path):
    # The control requests use the VPS. Never count their IP as a resolver.
    conn = http.client.HTTPSConnection('bash.ws', timeout=TIMEOUT)
    try:
        conn.request('GET', path, headers={'User-Agent': 'socks5-relay-manager', 'Cache-Control': 'no-cache'})
        return read_response(conn, 16384)
    finally:
        conn.close()


def countries(payload):
    records = json.loads(payload)
    if not isinstance(records, list):
        raise ValueError()
    found = []
    for record in records:
        if not isinstance(record, dict) or record.get('type') != 'dns':
            continue
        try:
            address = ipaddress.ip_address(str(record.get('ip')))
        except ValueError:
            continue
        if not address.is_global or address.is_multicast:
            continue
        code = str(record.get('country')).lower()
        if not re.fullmatch('[a-z]{2}', code):
            continue
        name = str(record.get('country_name') or '')
        fallback = name if re.fullmatch(r"[a-zA-Z .'-]{1,40}", name) else code.upper()
        country = COUNTRIES.get(code, fallback)
        if country not in found:
            found.append(country)
    return ' / '.join(found[:3])


def connect(sock, target):
    sock.sendall(b'\x05\x01\x00' + target + b'\x01\xbb')
    reply = recv(sock, 4)
    if reply[:3] != b'\x05\x00\x00':
        raise ValueError()
    size = {1: 4, 4: 16}.get(reply[3])
    if reply[3] == 3:
        size = recv(sock, 1)[0]
    if not size:
        raise ValueError()
    recv(sock, size + 2)


def elapsed(start):
    return max(1, round((time.monotonic() - start) * 1000))


def query(sock, key, name):
    # Plain SOCKS5 has no DNS-only operation. Stop once CONNECT returns.
    if not key:
        start = time.monotonic()
        connect(sock, b'\x03' + bytes([len(name)]) + name)
        return elapsed(start)
    # Use the same pinned endpoint IP, SNI, path and exit as sing-box. Do not
    # ask the local system or the SOCKS provider to resolve the DoH hostname.
    _, address, host = ENDPOINTS[key]
    connect(sock, b'\x01' + socket.inet_aton(address))
    qname = b''.join(bytes([len(part)]) + part for part in name.split(b'.')) + b'\x00'
    packet = struct.pack('!6H', 0, 256, 1, 0, 0, 0) + qname + b'\x00\x01\x00\x01'
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, timeout=TIMEOUT, context=context)
    try:
        conn.sock = context.wrap_socket(sock, server_hostname=host)
        # A closed tunnel must never cause HTTPConnection to dial directly.
        conn.auto_open = False
        start = time.monotonic()
        conn.request('POST', '/dns-query', packet, {
            'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message'})
        answer = read_response(conn, 4096)
        ms = elapsed(start)
        if (len(answer) < len(packet) or answer[:2] != packet[:2] or not answer[2] & 128
                or answer[3] & 15 or answer[6:8] == b'\x00\x00' or answer[12:len(packet)].lower() != packet[12:]):
            raise ValueError()
        return ms
    finally:
        conn.close()


def sample(row, name):
    if row['bind'] not in ('127.0.0.1', '0.0.0.0'):
        raise ValueError()
    with socket.create_connection(('127.0.0.1', row['port']), timeout=TIMEOUT) as sock:
        sock.sendall(b'\x05\x01\x02')
        if recv(sock, 2) != b'\x05\x02':
            raise ValueError()
        user, password = row['client_user'].encode(), row['client_password'].encode()
        sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
        if recv(sock, 2) != b'\x01\x00':
            raise ValueError()
        return query(sock, (row.get('access') or {}).get('exit_dns'), name)


def probe(row):
    failure = (OSError, Error, http.client.HTTPException, ValueError)
    try:
        token = api('/id').strip()
        if not re.fullmatch(rb'[a-zA-Z0-9]{8,48}', token):
            raise ValueError()
    except failure:
        return {'ok': False, 'text': '检测服务暂不可用'}
    try:
        ms = sample(row, b'1.' + token + b'.bash.ws')
    except failure:
        if (row.get('access') or {}).get('exit_dns'):
            return {'ok': False, 'text': '加密 DNS 查询失败，请检查落地线路'}
        ms = None
    try:
        country = countries(api('/dnsleak/test/' + token.decode('ascii') + '?json'))
    except failure:
        country = ''
    label = '查询' if (row.get('access') or {}).get('exit_dns') else '解析含建连'
    timing = f'{label} {ms} ms' if ms else '未测到耗时'
    return {'ok': bool(country and ms), 'text': (country or '国家未知') + ' · ' + timing}
