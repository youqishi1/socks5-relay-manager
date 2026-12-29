"""Per-entrance DNS over HTTPS. No extra listener or resident resolver."""
from access import AccessError

# Fixed bootstrap IPs avoid resolving the resolver via the VPS system DNS.
# Provider listings: https://www.dnscry.pt/public-resolvers/{sao01,nyc01,lax01}
ENDPOINTS = {
    'br-sao': ('巴西 · 圣保罗', '207.180.3.189', 'sao01.dnscry.pt'),
    'us-nyc': ('美国 · 纽约', '199.119.137.74', 'nyc01.dnscry.pt'),
    'us-lax': ('美国 · 洛杉矶', '104.156.154.11', 'lax01.dnscry.pt'),
    'near': ('自动就近 · Google', '8.8.8.8', 'dns.google'),
}
OPTIONS = {'upstream': '跟随落地（默认）', **{key: value[0] for key, value in ENDPOINTS.items()}}


def validate(key):
    if not isinstance(key, str) or key not in ENDPOINTS:
        raise AccessError('请选择有效的目标 DNS。')


def change(front, key):
    result = front.copy()
    if key == 'upstream':
        result.pop('exit_dns', None)
    else:
        validate(key)
        result['exit_dns'] = key
    return result


def label(front):
    return OPTIONS[(front or {}).get('exit_dns', 'upstream')]


def server(key, outbound):
    _, address, name = ENDPOINTS[key]
    return {'type': 'https', 'tag': 'dns-' + outbound, 'server': address,
            'tls': {'enabled': True, 'server_name': name},
            'path': '/dns-query', 'detour': outbound}


def attach(config, front, inbounds, outbound):
    # sing-box 1.14 keys the DNS cache by transport tag. Keep tags unique even
    # when two exits use the same provider. Match after the SOCKS source ACL.
    resolver = server(front['exit_dns'], outbound['tag'])
    dns = config.setdefault('dns', {'servers': [], 'cache_capacity': 1024, 'timeout': '4s'})
    dns['servers'].append(resolver)
    config['route']['rules'].append({
        'inbound': [item['tag'] for item in inbounds], 'action': 'resolve',
        'server': resolver['tag'], 'strategy': 'ipv4_only', 'timeout': '4s'})


def needs_test(row, previous):
    if not (row.get('access') or {}).get('exit_dns'):
        return False
    return (not previous or not previous['enabled']
            or (previous.get('access') or {}).get('exit_dns') != row['access']['exit_dns']
            or any(previous.get(k) != row.get(k) for k in
                   ('resolved_ip', 'upstream_port', 'upstream_user', 'upstream_password', 'lite')))
