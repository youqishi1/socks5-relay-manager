"""Assemble multiple isolated inlet routes for one sing-box process."""
import json

from access import AccessError, build_config

UNIT = 'socks-access-shared.service'
CONFIG = 'shared-access.json'


MODES = {'shared': '共享', 'independent': '独立', 'lite': '极简'}


def topology(row):
    if row.get('lite'):
        return 'lite'
    return 'shared' if row.get('shared') else 'independent'


def switch(row, mode):
    """Change only the service layout. Keep the pre-lite choice per node."""
    if mode == 'revert':
        if not row.get('lite'):
            return row
        mode = row.get('previous_mode', 'shared')
    if mode not in MODES or not row.get('access'):
        raise AccessError('仅加密节点可以切换运行方式。')
    changed = row.copy()
    if mode == 'lite':
        if not row.get('lite'):
            changed.update(lite=True, previous_mode=topology(row))
    else:
        changed.pop('lite', None)
        changed.pop('previous_mode', None)
    if mode == 'independent':
        changed.pop('shared', None)
    else:
        changed['shared'] = True
    return changed


def unit_for(row):
    return UNIT if row.get('shared') else f"socks-access@{row['port']}.service"


def render_group(entries):
    config = {'log': {'level': 'error'}, 'inbounds': [], 'outbounds': [],
              'route': {'rules': [{'network': 'udp', 'action': 'reject'}]}}
    rules = config['route']['rules']
    ports = set()
    for row, directory in entries:
        public_port = row['access']['port']
        if public_port in ports:
            raise AccessError('共享组内有重复的公网端口，已取消。')
        ports.add(public_port)
        if row['access'].get('socks5'):
            from socks_entry import guard
            extra = row['access']['socks5']['port']
            if extra in ports:
                raise AccessError('共享组内有重复的 SOCKS5 端口，已取消。')
            ports.add(extra)
            rules.append(guard(row, '-' + str(row['port'])))
        node = build_config(row, directory)
        suffix = '-' + str(row['port'])
        inbounds = node['inbounds']
        for inbound in inbounds:
            inbound['tag'] += suffix
        outbound, = node['outbounds']
        outbound['tag'] += suffix
        config['inbounds'].extend(inbounds)
        config['outbounds'].append(outbound)
        if row['access'].get('exit_dns'):
            from exit_dns import attach
            attach(config, row['access'], inbounds, outbound)
        rules.append({'inbound': [inbound['tag'] for inbound in inbounds],
                      'action': 'route', 'outbound': outbound['tag']})
    rules.append({'action': 'reject'})
    return json.dumps(config, ensure_ascii=False, indent=2) + '\n'
