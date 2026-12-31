"""Optional per-node client profiles. Never alter an installed relay or browser."""
import json

from access import AccessError, configs
from entrance_profiles import modes, profile


def choices(front):
    items = {'clash': 'Clash Verge'}
    labels = {'tcp': 'AnyTLS' if profile(front) == 'anytls' else 'SS',
              'tuic': 'TUIC', 'hysteria2': 'HY2'}
    for mode in modes(front):
        items[mode] = 'v2rayN · ' + labels[mode]
    items['shadowrocket'] = '小火箭规则'
    return items


# A reusable rules file, deliberately separate from the user's selected proxy.
# PROTOCOL must be nested in a logical rule. Never add a DIRECT fallback.
SHADOWROCKET = """# 在小火箭导入并选用此配置，选择已有节点，全局路由使用配置。
# 限制接管范围内的应用 UDP，可能影响音视频。文件不含节点或密码。
[General]
ipv6 = true
hijack-dns = :53
udp-policy-not-supported-behaviour = REJECT

[Rule]
NOT,((PROTOCOL,UDP)),PROXY
FINAL,REJECT
"""


def clash_profile(files):
    data = json.loads(files['clash-dual.yaml'])
    # Do not distribute the VPS's local SOCKS listener or credentials.
    data.pop('listeners', None)
    data['ipv6'] = True
    data['tun'] = {'enable': True, 'stack': 'mixed', 'auto-route': True,
                   'strict-route': True, 'auto-detect-interface': True,
                   'dns-hijack': ['any:53', 'tcp://any:53']}
    # Pass hostnames to the relay. Only the entrance hostname bootstraps locally.
    data['dns'] = {'enable': True, 'ipv6': True, 'enhanced-mode': 'fake-ip',
                   'fake-ip-range': '198.18.0.1/16', 'fake-ip-range6': 'fdfe:dcba:9876::1/64',
                   'proxy-server-nameserver': ['system'],
                   'nameserver': ['https://1.1.1.1/dns-query#中转出口']}
    data['rules'] = ['NETWORK,UDP,REJECT', 'MATCH,中转出口']
    return data


def sing_profile(files, mode):
    # The selected outbound keeps the original TLS settings. TUN is the only
    # inbound and the encrypted proxy is the only data outbound.
    outbound, = json.loads(files['v2rayn-' + mode + '.json'])['outbounds']
    return {
        'log': {'level': 'error'},
        'inbounds': [{'type': 'tun', 'tag': 'client', 'stack': 'mixed',
                      'address': ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
                      'auto_route': True, 'strict_route': True}],
        'dns': {'servers': [{'type': 'local', 'tag': 'bootstrap'},
                            {'type': 'fakeip', 'tag': 'virtual',
                             'inet4_range': '198.18.0.0/15', 'inet6_range': 'fc00::/18'}],
                'rules': [{'query_type': ['A', 'AAAA'], 'action': 'route', 'server': 'virtual'},
                          {'action': 'reject'}]},
        'outbounds': [outbound],
        'route': {'auto_detect_interface': True, 'default_domain_resolver': 'bootstrap',
                  'rules': [{'port': 53, 'action': 'hijack-dns'},
                            {'network': 'udp', 'action': 'reject'}],
                  'final': outbound['tag']}
    }


def download(row, address, locations, kind):
    front = row.get('access')
    if not front or not row['enabled'] or kind not in choices(front):
        raise AccessError('该入口未启用或不支持所选客户端，请刷新后重试。')
    if kind == 'shadowrocket':
        return 'shadowrocket-udp-guard.conf', SHADOWROCKET
    # Reuse the normal exporter so protocol changes and certificate pinning
    # cannot diverge. Only serialize the selected client, never the whole bundle.
    files = configs([row], address, locations)
    if kind == 'clash':
        data = clash_profile(files)
        suffix = 'clash.yaml'
    else:
        data = sing_profile(files, kind)
        suffix = 'sing-box-' + kind + '.json'
    filename = f"relay-{row['port']}-udp-guard-{suffix}"
    return filename, json.dumps(data, ensure_ascii=False, indent=2) + '\n'
