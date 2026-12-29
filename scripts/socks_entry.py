"""Optional, independently authenticated SOCKS5 ingress on an existing sing-box core."""
import base64
import ipaddress
import re
import secrets
import socket

from access import AccessError

MIN_PORT, MAX_PORT = 40001, 49999
TAG = 'extra-socks5'


def parse_sources(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise AccessError('请填写使用者的来源 IPv4 或 CIDR。')
    sources = []
    try:
        for item in value.replace('，', ',').split(','):
            network = ipaddress.IPv4Network(item.strip(), strict=True)
            if not network.prefixlen or network.is_multicast or network.network_address.is_unspecified:
                raise ValueError
            if str(network) not in sources:
                sources.append(str(network))
    except ValueError:
        raise AccessError('来源仅支持 IPv4 或规范网段，多个用逗号分隔。请勿填 *、0.0.0.0/0 或带端口的地址。') from None
    if len(','.join(sources)) > 512:
        raise AccessError('来源列表过长，请减少来源地址。')
    return sources


def validate(entry):
    if (not isinstance(entry, dict) or set(entry) != {'port', 'sources', 'password'}
            or type(entry['port']) is not int or not MIN_PORT <= entry['port'] <= MAX_PORT
            or not isinstance(entry['password'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,64}', entry['password'])
            or not isinstance(entry['sources'], list) or not all(isinstance(s, str) for s in entry['sources'])
            or parse_sources(','.join(entry['sources'])) != entry['sources']):
        raise AccessError('独立 SOCKS5 入口的端口、来源或凭据无效。')


def allocate(rows, preferred):
    reserved = {r['access']['socks5']['port'] for r in rows if (r.get('access') or {}).get('socks5')}
    for offset in range(MAX_PORT - MIN_PORT + 1):
        port = MIN_PORT + (preferred - MIN_PORT + offset) % (MAX_PORT - MIN_PORT + 1)
        if port in reserved:
            continue
        try:
            with socket.socket() as sock:
                sock.bind(('0.0.0.0', port))
                sock.listen(1)
            return port
        except OSError:
            continue
    raise AccessError('没有可用的独立 SOCKS5 端口。')


def change(manager, row, action, sources=''):
    if not row.get('access'):
        raise AccessError('请先为该中转配置加密入口。')
    front = row['access'].copy()
    entry = front.get('socks5')
    if action == 'off':
        front.pop('socks5', None)
    elif action == 'enable':
        allowed = parse_sources(sources)
        if not entry:
            entry = dict(port=allocate(manager.rows(), row['port'] + 20000), password=secrets.token_urlsafe(24))
        front['socks5'] = dict(entry, sources=allowed)
        validate(front['socks5'])
    elif action == 'rotate' and entry:
        front['socks5'] = dict(entry, password=secrets.token_urlsafe(24))
    else:
        raise AccessError('请选择有效的 SOCKS5 入口操作。')
    return dict(row, access=front)


def username(row):
    return 'relay' + str(row['port'])


def inbound(row):
    entry = row['access']['socks5']
    return {'type': 'socks', 'tag': TAG, 'listen': '0.0.0.0', 'listen_port': entry['port'],
            'users': [{'username': username(row), 'password': entry['password']}]}


def guard(row, suffix=''):
    # Match both conditions. Inverting a combined rule would reject other inbounds.
    return {'type': 'logical', 'mode': 'and',
            'rules': [{'inbound': [TAG + suffix]},
                      {'source_ip_cidr': row['access']['socks5']['sources'], 'invert': True}],
            'action': 'reject'}


def links(row, address):
    from access import validate_export_address
    entry = (row.get('access') or {}).get('socks5')
    if not entry or not row['enabled'] or not address:
        return {}
    validate_export_address(address)
    server = address + ':' + str(entry['port'])
    auth = username(row) + ':' + entry['password']
    encoded = base64.urlsafe_b64encode(auth.encode()).decode().rstrip('=')
    return {'url': 'socks5://' + auth + '@' + server, 'line': server + ':' + auth,
            'v2rayn': 'socks://' + encoded + '@' + server + '#SOCKS5-' + str(row['port'])}
