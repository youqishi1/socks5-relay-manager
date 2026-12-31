"""Per-entrance DNS over HTTPS. No extra listener or resident resolver."""
from access import AccessError

# Fixed bootstrap IPs avoid resolving the resolver via the VPS system DNS.
# See https://www.dnscry.pt/public-resolvers/ (host prefix identifies the listing).
# Mexico: https://jlongua.github.io/plan9-dns/ . Indonesia: https://dns.gi.co.id/
# Keep the first five CLI options stable across updates.
ENDPOINTS = {
    'br-sao': ('巴西 · 圣保罗', '207.180.3.189', 'sao01.dnscry.pt'),
    'us-nyc': ('美国 · 纽约', '199.119.137.74', 'nyc01.dnscry.pt'),
    'us-lax': ('美国 · 洛杉矶', '104.156.154.11', 'lax01.dnscry.pt'),
    'near': ('自动就近 · Google', '8.8.8.8', 'dns.google'),
    'cloudflare': ('自动就近 · Cloudflare', '1.1.1.1', 'cloudflare-dns.com'),
    'mx-mex': ('墨西哥 · 墨西哥城', '216.238.80.219', 'helios.plan9-dns.com'),
    'ca-yyz': ('加拿大 · 多伦多', '172.93.167.214', 'yyz01.dnscry.pt'),
    'ca-yvr': ('加拿大 · 温哥华', '23.154.81.92', 'yvr01.dnscry.pt'),
    'ca-ymq': ('加拿大 · 蒙特利尔', '147.189.136.183', 'ymq01.dnscry.pt'),
    'sg-sin': ('新加坡', '157.20.105.115', 'sin03.dnscry.pt'),
    'jp-tyo': ('日本 · 东京', '45.67.86.123', 'tyo03.dnscry.pt'),
    'id-gi': ('印尼 · GI', '103.141.154.3', 'dns.gi.co.id'),
    'my-jhb': ('马来西亚 · 柔佛', '45.249.91.150', 'jhb01.dnscry.pt'),
    'vn-han': ('越南 · 河内', '103.199.16.93', 'han01.dnscry.pt'),
    'kr-sel': ('韩国 · 首尔', '151.245.106.181', 'sel02.dnscry.pt'),
    'hk-hkg': ('中国香港', '96.9.228.27', 'hkg01.dnscry.pt'),
    'tw-tpe': ('中国台湾 · 台北', '103.131.189.191', 'tpe01.dnscry.pt'),
    'in-bom': ('印度 · 孟买', '157.20.27.79', 'bom02.dnscry.pt'),
    'au-syd': ('澳大利亚 · 悉尼', '195.114.14.74', 'syd02.dnscry.pt'),
    'de-fra': ('德国 · 法兰克福', '45.82.120.61', 'fra01.dnscry.pt'),
    'fr-par': ('法国 · 巴黎', '89.117.2.17', 'par01.dnscry.pt'),
    'gb-lon': ('英国 · 伦敦', '45.67.84.132', 'lon01.dnscry.pt'),
    'nl-ams': ('荷兰 · 阿姆斯特丹', '45.86.162.110', 'ams02.dnscry.pt'),
    'ie-dub': ('爱尔兰 · 都柏林', '194.26.213.15', 'dub01.dnscry.pt'),
    'es-mad': ('西班牙 · 马德里', '5.134.118.198', 'mad01.dnscry.pt'),
    'pt-lis': ('葡萄牙 · 里斯本', '143.20.12.32', 'lis01.dnscry.pt'),
    'ch-zrh': ('瑞士 · 苏黎世', '94.26.35.57', 'zrh01.dnscry.pt'),
    'at-vie': ('奥地利 · 维也纳', '83.138.55.186', 'vie01.dnscry.pt'),
    'pl-waw': ('波兰 · 华沙', '195.3.221.162', 'waw01.dnscry.pt'),
    'cz-prg': ('捷克 · 布拉格', '195.123.245.19', 'prg01.dnscry.pt'),
    'sk-bts': ('斯洛伐克 · 布拉迪斯拉发', '95.131.202.105', 'bts01.dnscry.pt'),
    'se-sto': ('瑞典 · 斯德哥尔摩', '195.72.60.66', 'sto01.dnscry.pt'),
    'no-trf': ('挪威 · 桑讷菲尤尔', '194.32.107.48', 'trf01.dnscry.pt'),
    'fi-hel': ('芬兰 · 赫尔辛基', '37.228.129.160', 'hel01.dnscry.pt'),
    'ee-tll': ('爱沙尼亚 · 塔林', '185.194.53.22', 'tll01.dnscry.pt'),
    'lt-vno': ('立陶宛 · 维尔纽斯', '162.254.86.13', 'vno01.dnscry.pt'),
    'ro-buh': ('罗马尼亚 · 布加勒斯特', '185.93.221.167', 'buh01.dnscry.pt'),
    'bg-sof': ('保加利亚 · 索非亚', '79.124.7.43', 'sof01.dnscry.pt'),
    'al-tia': ('阿尔巴尼亚 · 地拉那', '185.75.243.80', 'tia01.dnscry.pt'),
    'md-kiv': ('摩尔多瓦 · 基希讷乌', '176.123.10.105', 'kiv01.dnscry.pt'),
    'ru-mow': ('俄罗斯 · 莫斯科', '93.183.106.222', 'mow01.dnscry.pt'),
    'tr-ist': ('土耳其 · 伊斯坦布尔', '193.228.1.199', 'ist01.dnscry.pt'),
}
OPTIONS = {'upstream': '跟随落地（默认）', **{key: value[0] for key, value in ENDPOINTS.items()}}


# A location describes the operator's published site, not a measured DNS country.
GROUPS = (
    ('默认与就近', ('upstream', 'near', 'cloudflare')),
    ('美洲', ('br-sao', 'us-nyc', 'us-lax', 'mx-mex', 'ca-yyz', 'ca-yvr', 'ca-ymq')),
    ('亚太', ('sg-sin', 'jp-tyo', 'id-gi', 'my-jhb', 'vn-han', 'kr-sel', 'hk-hkg', 'tw-tpe', 'in-bom', 'au-syd')),
    ('欧洲', ('de-fra', 'fr-par', 'gb-lon', 'nl-ams', 'ie-dub', 'es-mad', 'pt-lis', 'ch-zrh', 'at-vie',
              'pl-waw', 'cz-prg', 'sk-bts', 'se-sto', 'no-trf', 'fi-hel', 'ee-tll', 'lt-vno', 'ro-buh',
              'bg-sof', 'al-tia', 'md-kiv', 'ru-mow', 'tr-ist')),
)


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
    return (not previous or not previous['enabled']
            or (previous.get('access') or {}).get('exit_dns') != row['access']['exit_dns']
            or any(previous.get(k) != row.get(k) for k in
                   ('resolved_ip', 'upstream_port', 'upstream_user', 'upstream_password', 'lite')))
