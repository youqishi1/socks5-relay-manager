"""On-demand evidence of relay activity from existing sockets and log tails."""
from collections import Counter
import ipaddress
import os
from pathlib import Path
import re
import subprocess

from manager import FIRST, LAST


LOG_BUDGET = 512 * 1024
TAIL_LIMIT = 32 * 1024
RECORD = re.compile(
    rb'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) port=(\d+) error=\d+ in=(\d+) out=(\d+) duration=\d+'
)


def connected_ports(ports):
    try:
        result = subprocess.run(
            ['ss', '-Hnt', 'state', 'established', f'( sport >= :{FIRST} and sport <= :{LAST} )'],
            capture_output=True, text=True, timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    counts = Counter()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 4:
            port = fields[-2].rsplit(':', 1)[-1]
            if port.isascii() and port.isdecimal() and int(port) in ports:
                counts[int(port)] += 1
    return counts


def last_forwarded(path, port, limit):
    try:
        with path.open('rb') as log:
            size = os.fstat(log.fileno()).st_size
            offset = max(0, size - limit)
            log.seek(offset)
            data = log.read(limit)
    except OSError:
        return None
    if offset:
        data = data.partition(b'\n')[2]
    # A record being written concurrently is not a complete observation.
    records = data.split(b'\n')[:-1]
    for line in reversed(records):
        if line == b'# relay generation':
            break
        match = RECORD.fullmatch(line.rstrip(b'\r'))
        if match and int(match[2]) == port and (int(match[3]) or int(match[4])):
            return match[1].decode('ascii')
    return None


def endpoint(ip, port):
    address = ipaddress.ip_address(ip.strip('[]'))
    return getattr(address, 'ipv4_mapped', None) or address, int(port)


def lite_activity(rows):
    # Only inspect established TCP sockets owned by the shared core. Multiple
    # accounts on one address cannot be distinguished without traffic logging.
    result = {r['port']: {'connections': None, 'recent': None, 'lite': '未读到上游连接' if r['enabled'] else '已暂停，无需检测'} for r in rows}
    from shared_access import UNIT
    try:
        peers = {r['port']: endpoint(r['resolved_ip'], r['upstream_port']) for r in rows if r['enabled']}
        if not peers:
            return result
        pid_info = subprocess.run(['systemctl', 'show', UNIT, '-p', 'MainPID'], capture_output=True,
                                  text=True, timeout=2)
        pid = pid_info.stdout.partition('=')[2].strip()
        if pid_info.returncode or not pid.isdecimal() or pid == '0':
            return result
        owner = re.compile(r'pid=' + pid + r'[,)]')
        ports = {peer[1] for peer in peers.values()}
        if len(ports) > 512:
            return result
        expr = '( ' + ' or '.join(f'dport = :{port}' for port in sorted(ports)) + ' )'
        sockets = subprocess.run(['ss', '-Hntp', 'state', 'established', expr],
                                 capture_output=True, text=True, timeout=2)
        if sockets.returncode:
            return result
        counts = Counter()
        for line in sockets.stdout.splitlines():
            fields = line.split(None, 4)
            if len(fields) < 4:
                return result
            key = endpoint(*fields[3].rsplit(':', 1))
            if len(fields) < 5 or 'pid=' not in fields[4]:
                return result
            if owner.search(fields[4]):
                counts[key] += 1
        multiplicity = Counter(peers.values())
        for port, peer in peers.items():
            if multiplicity[peer] > 1:
                result[port]['lite'] = '同一上游，无法区分节点'
            else:
                result[port].update(connections=counts[peer], lite='当前上游 TCP 连接')
    except (OSError, subprocess.TimeoutExpired, KeyError, ValueError):
        pass
    return result


def snapshot(rows, log_dir):
    lite = [row for row in rows if row.get('lite')]
    result = lite_activity(lite) if lite else {}
    ports = {row['port'] for row in rows if not row.get('lite')}
    if ports:
        limit = min(TAIL_LIMIT, LOG_BUDGET // len(ports))
        counts = connected_ports(ports)
        for port in ports:
            result[port] = {'connections': None if counts is None else counts[port],
                            'recent': last_forwarded(Path(log_dir) / f'relay-{port}.log', port, limit)}
    return result
