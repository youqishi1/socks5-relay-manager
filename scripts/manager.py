#!/usr/bin/env python3
"""Root-only, per-port 3proxy manager. No third-party Python dependencies."""
import contextlib
import copy
import datetime
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path('/etc/socks5-relay-manager')
LOG = Path('/var/log/socks5-relay-manager')
BINARY = Path('/opt/socks5-relay-manager/3proxy')
APP = Path('/opt/socks5-relay-manager')
IP_URL = 'https://api.ipify.org'
FIRST, LAST = 20001, 29999


class Error(Exception):
    pass


class OperationBusy(Error):
    """A web request can retry without queueing behind a relay operation."""


def private_dir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def atomic(path, data):
    """Write, fsync, replace and fsync the containing directory."""
    private_dir(path.parent)
    fd, name = tempfile.mkstemp(prefix='.new-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.chmod(name, 0o600)
            stream.write(data.encode('utf-8') if isinstance(data, str) else data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        if os.name != 'nt':
            dfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def write_json(path, data):
    atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + '\n')


def read_json(path):
    try:
        if path.stat().st_size > 8 * 1024 * 1024:
            raise Error('配置文件过大。')
        return json.loads(path.read_text(encoding='utf-8'))
    except (ValueError, OSError) as exc:
        raise Error('配置文件读取失败，请使用受信任的备份恢复。') from exc


def quote(value):
    return '"' + value.replace('"', '""') + '"'


def credential(value, label, username=False):
    if not isinstance(value, str) or not 1 <= len(value.encode('utf-8')) <= 128:
        raise Error(label + '必须为 1–128 字节。')
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise Error(label + '不能包含换行、制表符或控制字符。')
    if username and not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', value):
        raise Error(label + '仅允许字母、数字、下划线、点、@、短横线。')
    return value


def host(value):
    if not isinstance(value, str) or len(value) > 253:
        raise Error('上游地址无效。')
    try:
        addr = ipaddress.ip_address(value)
        if addr.is_unspecified or addr.is_multicast:
            raise Error('上游必须是有效的单播 IP 地址。')
        return str(addr)
    except ValueError:
        pass
    if not re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', value):
        raise Error('请输入合法 IP 或域名，不要包含协议、路径或空格。')
    if any(not x or len(x) > 63 or x.startswith('-') or x.endswith('-') for x in value.split('.')):
        raise Error('域名格式无效。')
    return value


def normalize_note(value):
    note = value.strip()
    if len(note) > 32 or (note and not note.isprintable()):
        raise Error('备注最多 32 个字符，且请使用单行文字。')
    return note


def validate(row):
    fields = {'port', 'upstream_host', 'upstream_port', 'upstream_user', 'upstream_password',
              'client_user', 'client_password', 'sources', 'bind', 'enabled'}
    if not isinstance(row, dict) or set(row) - fields - {'resolved_ip', 'access', 'shared', 'lite', 'previous_mode'} or fields - set(row):
        raise Error('配置字段不完整或含有未知字段。')
    if 'lite' in row or 'previous_mode' in row:
        if (row.get('lite') is not True or row.get('shared') is not True
                or row.get('previous_mode') not in ('shared', 'independent')):
            raise Error('极简模式必须使用共享入口，且保留有效的还原方式。')
    if 'shared' in row and (row['shared'] is not True or not row.get('access')):
        raise Error('只有加密入口可加入共享组。')
    for key, low, high in [('port', FIRST, LAST), ('upstream_port', 1, 65535)]:
        if type(row[key]) is not int or not low <= row[key] <= high:
            raise Error('端口范围无效。')
    host(row['upstream_host'])
    credential(row['upstream_user'], '上游账号')
    if row['upstream_user'] == '*':
        raise Error('上游账号不能为 *（3proxy 保留语法）。')
    credential(row['upstream_password'], '上游密码')
    credential(row['client_user'], '客户端账号', True)
    credential(row['client_password'], '客户端密码')
    if type(row['enabled']) is not bool:
        raise Error('启用状态无效。')
    try:
        bind = ipaddress.ip_address(row['bind'])
        if bind.version != 4 or bind.is_multicast:
            raise ValueError()
    except ValueError as exc:
        raise Error('监听地址必须为本机 IPv4 或 0.0.0.0。') from exc
    sources = row['sources']
    if not isinstance(sources, list) or not 1 <= len(sources) <= 100:
        raise Error('至少需要一个允许来源 IP/CIDR，或 *。')
    try:
        for source in sources:
            if source != '*':
                if ipaddress.ip_network(source, strict=False).version != 4:
                    raise ValueError()
    except (ValueError, TypeError) as exc:
        raise Error('来源列表只接受 IPv4、IPv4 CIDR 或 *。') from exc
    if 'resolved_ip' in row:
        try:
            resolved = ipaddress.ip_address(row['resolved_ip'])
            if resolved.is_unspecified or resolved.is_multicast:
                raise ValueError()
        except ValueError as exc:
            raise Error('解析后的上游地址无效。') from exc
    if row.get('access') is not None:
        from access import AccessError, validate as validate_access
        try:
            validate_access(row['access'])
        except AccessError as exc:
            raise Error(str(exc)) from None
        if row['bind'] != '127.0.0.1':
            raise Error('加密节点的本机 SOCKS5 仅允许监听 127.0.0.1。')
    return row


def resolve(value):
    host(value)
    try:
        # Resolve before fakeresolve; never hand a parent domain to fakeresolve.
        results = socket.getaddrinfo(value, None, type=socket.SOCK_STREAM)
        return str(ipaddress.ip_address(results[0][4][0]))
    except (OSError, ValueError) as exc:
        raise Error('上游 DNS 解析失败或地址不可用。') from exc


def render(row, logdir=LOG, probe_port=None, *, runtime=False):
    # The persisted copy must remain byte-compatible with older launchers.
    # At runtime fakeresolve + socks5+ need no local 3proxy DNS cache.
    validate(row)
    if 'resolved_ip' not in row:
        raise Error('配置生成失败：缺少已解析的上游 IP。')
    # Exactly one allow and exactly one weight-1000 parent. Only TCP CONNECT.
    sources = '*' if '*' in row['sources'] else ','.join(sorted(set(row['sources'] + ['127.0.0.1'])))
    return '\n'.join([
        '# Generated by socks5-relay-manager; do not edit.',
        'maxconn 512', 'timeouts 1 5 15 30 60 300 5 10 8 5',
        *([] if runtime else ['nscache 65536']), 'fakeresolve', 'parentretries 1',
        'log ' + quote(str(logdir / ('relay-' + str(row['port']) + '.log'))),
        'logformat "L%Y-%m-%d %H:%M:%S port=%p error=%E in=%I out=%O duration=%D"',
        'users ' + quote(row['client_user'] + ':CL:' + row['client_password']),
        'auth strong', 'flush',
        'allow ' + quote(row['client_user']) + ' ' + sources + ' * * CONNECT',
        'parent 1000 socks5+ ' + quote(row['resolved_ip']) + ' ' + str(row['upstream_port'])
        + ' ' + quote(row['upstream_user']) + ' ' + quote(row['upstream_password']),
        'deny *',
        'socks -u2 ' + ('-ocTCP_NODELAY -osTCP_NODELAY ' if runtime else '') + '-p' + str(probe_port or row['port']) + ' -i' + ('127.0.0.1' if probe_port else row['bind']),
        '',
    ])


def free_port(bind='127.0.0.1'):
    with socket.socket() as sock:
        sock.bind((bind, 0))
        return sock.getsockname()[1]


def recv(sock, count):
    result = b''
    while len(result) < count:
        part = sock.recv(count - len(result))
        if not part:
            raise Error('SOCKS5 服务提前断开连接。')
        result += part
    return result


def socks_auth(address, port, user, password):
    stage = 'connect'
    try:
        with socket.create_connection((address, port), timeout=5) as sock:
            sock.settimeout(5)
            stage = 'method'
            sock.sendall(b'\x05\x01\x02')
            if recv(sock, 2) != b'\x05\x02':
                raise Error('SOCKS5 服务不支持所需的账号密码认证。')
            u, p = user.encode(), password.encode()
            stage = 'auth'
            sock.sendall(b'\x01' + bytes([len(u)]) + u + bytes([len(p)]) + p)
            if recv(sock, 2) != b'\x01\x00':
                raise Error('SOCKS5 账号或密码认证失败。')
    except socket.timeout as exc:
        messages = {
            'connect': 'SOCKS5 TCP 建连超时（5 秒）：尚未进入账号密码认证。',
            'method': 'SOCKS5 协议协商超时（5 秒）：TCP 已连接，但未收到认证方式响应。',
            'auth': 'SOCKS5 账号密码认证响应超时（5 秒）：已提交认证，未收到结果；不等于密码错误。',
        }
        raise Error(messages[stage]) from exc
    except OSError as exc:
        raise Error('无法连接 SOCKS5 服务（连接被拒绝或网络不可达）。') from exc


def health(address, port, user, password, url=IP_URL, *, local_relay=False):
    from urllib.parse import quote as urlquote
    start = time.monotonic()
    # curl already authenticates and sends CONNECT. Keep the separate
    # negotiation check for untrusted external upstreams and their diagnostics.
    if not local_relay:
        socks_auth(address, port, user, password)
    proxy_host = '[' + address + ']' if ':' in address else address
    proxy = 'socks5h://' + urlquote(user, safe='') + ':' + urlquote(password, safe='') + '@' + proxy_host + ':' + str(port)
    def curl_quote(v):
        return '"' + v.replace('\\', '\\\\').replace('"', '\\"') + '"'
    config = 'proxy = ' + curl_quote(proxy) + '\nurl = ' + curl_quote(url) + '\nnoproxy = ""\n'
    env = {k: v for k, v in os.environ.items() if k.lower() not in {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}}
    try:
        result = subprocess.run(['curl', '-q', '--config', '-', '--silent', '--show-error', '--fail',
                                 '--connect-timeout', '5', '--max-time', '15', '--max-filesize', '128',
                                 '--proto', '=https,http'], input=config, text=True, capture_output=True,
                                timeout=18, env=env)
    except subprocess.TimeoutExpired as exc:
        raise Error('出口检测超时。') from exc
    if result.returncode:
        # Never print curl stderr: it may contain provider credentials or a URL.
        reasons = {5: '代理地址解析失败', 6: '目标域名解析失败', 7: '无法连接代理',
                   22: '出口检测网站返回 HTTP 错误', 28: '上游或目标超时',
                   35: '目标 TLS 握手失败', 60: '目标 TLS 证书校验失败',
                   97: '上游 SOCKS5 认证失败、DNS 失败或拒绝连接'}
        raise Error('出口检测失败：' + reasons.get(result.returncode, '连接失败') + '（curl ' + str(result.returncode) + '）。')
    try:
        exit_ip = str(ipaddress.ip_address(result.stdout.strip()))
    except ValueError as exc:
        raise Error('检测返回内容不是有效 IP 地址。') from exc
    return exit_ip, round((time.monotonic() - start) * 1000)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def check_config(row, binary=BINARY):
    """Real 3proxy parser and loopback listener, not a fictitious --check flag."""
    with tempfile.TemporaryDirectory(prefix='socks-config-') as folder:
        directory = Path(folder)
        os.chmod(directory, 0o700)
        port = free_port()
        config = directory / 'check.cfg'
        atomic(config, render(row, directory, port, runtime=True))
        with open(directory / 'stderr', 'wb') as stderr:
            process = subprocess.Popen([str(binary), str(config)], stdout=subprocess.DEVNULL, stderr=stderr)
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise Error('3proxy 配置语法验证失败；旧配置未变。')
                    try:
                        socks_auth('127.0.0.1', port, row['client_user'], row['client_password'])
                        return
                    except Error:
                        time.sleep(0.1)
                raise Error('3proxy 配置验证失败：未启动认证监听端口。')
            finally:
                stop_process(process)


class Systemd:
    @staticmethod
    def unit(port):
        return 'socks-relay@' + str(port) + '.service'

    def call(self, *args, required=True):
        result = subprocess.run(['systemctl', *args], capture_output=True, timeout=35)
        if required and result.returncode:
            raise Error('systemd 操作失败；请查看运行状态或受保护的日志。')
        return result.returncode == 0

    def start(self, unit, action='start'):
        # A validated management action can start a unit even after frequent
        # edits or a failed revision. Automatic restarts still use systemd's limit.
        self.call('reset-failed', unit, required=False)
        self.call(action, unit)

    def apply(self, port, row):
        access_unit = 'socks-access@' + str(port) + '.service'
        has_access_unit = Path('/etc/systemd/system/socks-access@.service').exists()
        if has_access_unit:
            if not self.call('stop', access_unit, required=False) and self.call('is-active', '--quiet', access_unit, required=False):
                raise Error('无法停止此端口原来的独立入口。')
        if row and row['enabled'] and not row.get('lite'):
            self.call('enable', self.unit(port))
            self.start(self.unit(port), 'restart')
            deadline = time.monotonic() + 7
            while time.monotonic() < deadline:
                if self.active(port) and self.owns_listener(port):
                    break
                time.sleep(0.1)
            else:
                raise Error('服务启动失败或端口未监听。')
            if row.get('access') and not row.get('shared'):
                self.call('enable', access_unit)
                self.start(access_unit, 'restart')
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    if self.call('is-active', '--quiet', access_unit, required=False) and self.access_ready(row['access'], access_unit):
                        return
                    time.sleep(0.1)
                raise Error('双模式入口未正常启动。')
            if has_access_unit:
                self.call('disable', access_unit, required=False)
        else:
            self.call('stop', self.unit(port))
            self.call('disable', self.unit(port), required=False)
            if has_access_unit:
                self.call('disable', access_unit, required=False)

    def retire_local_units(self, ports):
        # Stop and disable the old per-port services together, once per switch.
        units = [name for port in ports for name in (self.unit(port), f'socks-access@{port}.service')]
        if units:
            self.call('stop', *units)
            self.call('disable', *units)

    def access_ready(self, front, unit):
        from entrance_profiles import udp_only
        return (self.owns_listener(front['port'], unit=unit, both=True, udp_only=udp_only(front))
                and ('socks5' not in front or self.owns_listener(front['socks5']['port'], unit=unit)))

    def refresh_access(self, port, row):
        if not row['enabled'] or row.get('shared'):
            return
        unit = f'socks-access@{port}.service'
        self.start(unit, 'restart')
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.access_ready(row['access'], unit):
                return
            time.sleep(0.1)
        raise Error('更新后独立入口未正常监听。')

    def stop_shared(self):
        from shared_access import UNIT
        self.call('stop', UNIT)

    def start_shared(self, ports):
        from shared_access import UNIT
        if not ports:
            self.call('disable', UNIT)
            return
        self.call('enable', UNIT)
        self.start(UNIT)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.shared_ready(UNIT, ports):
                return
            time.sleep(0.1)
        raise Error('共享入口未正常启动，或有公网端口未开始监听。')

    @staticmethod
    def shared_ready(unit, ports):
        active, ready = Systemd.shared_status(unit, ports)
        return active and all(port in ready for port, _ in ports)

    @staticmethod
    def shared_status(unit, ports):
        # The same process owns the whole group. Take one bounded snapshot per
        # protocol, still matching the exact PID, port and transport.
        result = subprocess.run(['systemctl', 'show', unit, '-p', 'MainPID', '-p', 'ActiveState'],
                                capture_output=True, text=True, timeout=5)
        props = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        pid = props.get('MainPID', '')
        if result.returncode or props.get('ActiveState') != 'active' or not pid.isdecimal() or pid == '0':
            return False, set()
        ready = {port for port, _ in ports}
        owner = re.compile(r'pid=' + pid + r'[,)]')
        for proto in ('t', 'u'):
            # Only 3xxxx can require UDP. 2xxxx and 4xxxx are TCP-only.
            required = {port for port, udp_only in ports
                        if (proto == 'u' and 30001 <= port <= 39999) or (proto == 't' and not udp_only)}
            if not required:
                continue
            result = subprocess.run(['ss', '-H', '-ln' + proto + 'p', '( sport >= :20001 and sport <= :49999 )'],
                                    capture_output=True, text=True, timeout=5)
            if result.returncode:
                ready.difference_update(required)
                continue
            for line in result.stdout.splitlines():
                fields = line.split(None, 5)
                if len(fields) == 6 and owner.search(fields[5]):
                    number = fields[3].rsplit(':', 1)[-1]
                    if number.isdecimal() and (int(number) >= 30001 or fields[3] == '127.0.0.1:' + number):
                        required.discard(int(number))
            ready.difference_update(required)
        return True, ready

    def active(self, port):
        return self.call('is-active', '--quiet', self.unit(port), required=False)

    def owns_listener(self, port, unit=None, both=False, udp_only=False):
        # A different process occupying the port must not satisfy startup checks.
        pid = subprocess.run(['systemctl', 'show', unit or self.unit(port), '--property=MainPID'],
                             capture_output=True, text=True, timeout=5).stdout.partition('=')[2].strip()
        sockets = subprocess.run(['ss', '-H', '-lnup' if udp_only else '-lntp', 'sport = :' + str(port)],
                                 capture_output=True, text=True, timeout=5).stdout
        found = pid.isdecimal() and pid != '0' and re.search(r'pid=' + pid + r'[,)]', sockets) is not None
        if both and found and not udp_only:
            udp = subprocess.run(['ss', '-H', '-lnup', 'sport = :' + str(port)], capture_output=True, text=True, timeout=5).stdout
            found = re.search(r'pid=' + pid + r'[,)]', udp) is not None
        return found


def listening(port, bind='0.0.0.0'):
    try:
        with socket.create_connection(('127.0.0.1' if bind == '0.0.0.0' else bind, port), timeout=0.3):
            return True
    except OSError:
        return False


class Manager:
    def __init__(self, root=ROOT, log=LOG, binary=BINARY, backend=None, ip_url=IP_URL, readonly=False, access_binary=APP / 'sing-box'):
        self.root, self.log, self.binary = Path(root), Path(log), Path(binary)
        self.backend = backend or Systemd()
        self.ip_url = ip_url
        self.access_binary = Path(access_binary)
        if not readonly:
            private_dir(self.root)
            private_dir(self.log)

    @contextlib.contextmanager
    def lock(self, wait=True, read_only=False):
        # No credentials in the lock. flock is per-process and crash-safe.
        import fcntl
        with open(self.root / 'manager.lock', 'a+b') as stream:
            if not read_only:
                os.chmod(stream.name, 0o600)
            mode = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
            try:
                fcntl.flock(stream, mode if wait else mode | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OperationBusy('正在更新中转，请稍后重试。') from None
            if read_only:
                if (self.root / 'pending.json').exists():
                    raise OperationBusy('中转配置正在等待恢复，请在 VPS 终端检查 sb1。')
            else:
                self.recover()
            yield

    def pointer_path(self, port):
        return self.root / 'ports' / str(port) / 'active.json'

    def current_pointer(self, port):
        path = self.pointer_path(port)
        return read_json(path) if path.is_file() else None

    def pointers(self):
        return {str(p.parent.name): read_json(p) for p in (self.root / 'ports').glob('*/active.json')}

    def revision(self, port, pointer):
        revision = pointer.get('revision') if isinstance(pointer, dict) else None
        if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{32}', revision):
            raise Error('配置版本标识无效。')
        return self.root / 'ports' / str(int(port)) / 'revisions' / revision

    def row(self, port, pointer=None, with_note=False, *, web=False):
        pointer = pointer or read_json(self.pointer_path(port))
        row = validate(read_json(self.revision(port, pointer) / 'relay.json'))
        if row['port'] != int(port):
            raise Error('配置中的端口与服务编号不一致。')
        if with_note and pointer.get('note'):
            row['note'] = pointer['note']
            if pointer.get('private_note'):
                row['private_note'] = True
        if web:
            row['_pointer'] = pointer
        return row

    def rows(self, with_note=False, *, web=False):
        return [self.row(p, pointer, with_note=with_note, web=web)
                for p, pointer in sorted(self.pointers().items(), key=lambda x: int(x[0]))]

    def set_note(self, port, value, *, private=False):
        note = normalize_note(value)
        pointer = read_json(self.pointer_path(port))
        row = self.row(port, pointer)
        private = bool(private and note)
        if note != pointer.get('note', '') or private != bool(pointer.get('private_note')):
            if private:
                pointer['private_note'] = True
            else:
                pointer.pop('private_note', None)
            if note:
                pointer['note'] = note
            else:
                pointer.pop('note', None)
            self.set_pointer(port, pointer)
        if note:
            row['note'] = note
            if private:
                row['private_note'] = True
        return row

    def allocate(self):
        existing = self.pointers()
        for port in range(FIRST, LAST + 1):
            if str(port) in existing:
                continue
            try:
                with socket.socket() as sock:
                    if os.name == 'posix':
                        # Ignore old TIME_WAIT sockets, but never set SO_REUSEPORT.
                        # listen() still rejects any existing live listener.
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(('0.0.0.0', port))
                    sock.listen(1)
                return port
            except OSError:
                continue
        raise Error('20001–29999 没有可用端口。')

    def verify(self, row):
        address = '127.0.0.1' if row['bind'] == '0.0.0.0' else row['bind']
        return health(address, row['port'], row['client_user'], row['client_password'], self.ip_url,
                      local_relay=address == '127.0.0.1')

    def cache_verified(self, row, pointer, ip):
        # Never repeat the network probe just to populate the dashboard.
        path = self.revision(row['port'], pointer) / 'exit-location.json'
        result = {'ip': ip, 'country': '', 'checked': time.time(), 'country_checked': 0, 'pending_country': True}
        try:
            if path.exists():
                old = read_json(path)
                if old.get('ip') == ip and old.get('country') and 0 <= time.time() - old['country_checked'] < 86400:
                    result.update(country=old['country'], country_checked=old['country_checked'], pending_country=False)
            write_json(path, result)
        except (Error, KeyError, TypeError, OSError):
            pass

    def exit_location(self, row, refresh=False, cached_only=False, cooldown=0, *, pointer=None):
        port = row['port']
        path = self.revision(port, pointer or read_json(self.pointer_path(port))) / 'exit-location.json'
        cached = {'ip': '', 'country': '', 'checked': 0}
        age = float('inf')
        country_at = 0
        now = time.time()
        try:
            candidate = read_json(path)
            if isinstance(candidate['ip'], str) and isinstance(candidate['country'], str):
                age = now - candidate['checked']
                cached = candidate
                country_at = candidate.get('country_checked', candidate['checked'])
                if type(country_at) not in (int, float):
                    country_at = 0
        except (Error, KeyError, TypeError):
            pass
        lifetime = cooldown if refresh else (86400 if cached['country'] else 300)
        if cached_only:
            return cached
        from exit_location import country_for
        if cached.get('pending_country') and 0 <= age < lifetime:
            cached.pop('pending_country')
            cached.update(country=country_for(cached['ip']), country_checked=time.time())
            try:
                write_json(path, cached)
            except OSError:
                pass
        if 0 <= age < lifetime:
            return cached
        try:
            ip, _ = self.verify(row)
        except (Error, OSError):
            ip = ''
        country = ''
        if ip:
            if cached['ip'] == ip and cached['country'] and 0 <= now - country_at < 86400:
                country = cached['country']
            else:
                country = country_for(ip)
                country_at = time.time()
        result = {'ip': ip, 'country': country, 'checked': time.time(), 'country_checked': country_at if country else 0}
        try:
            write_json(path, result)
        except OSError:
            pass
        return result

    def exit_locations(self, rows, refresh=False, cached_only=False):
        candidates = [row for row in rows if row['enabled'] and row.get('access')]

        def detect(row):
            result = self.exit_location(row, refresh=refresh, cached_only=cached_only)
            return row['port'], (result['ip'], result['country'])

        if not candidates:
            return {}
        if cached_only:
            return dict(map(detect, candidates))
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(4, len(candidates))) as pool:
            return dict(pool.map(detect, candidates))

    def backup(self, kind='manual', *, pointers=None):
        directory = self.root / 'backups'
        name = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8] + f'.{kind}.backup.json'
        pointers = self.pointers() if pointers is None else pointers
        rows = [self.row(port, pointers[port]) for port in sorted(pointers, key=int)]
        notes = {port: {'text': p['note'], 'private': bool(p.get('private_note'))}
                 for port, p in pointers.items() if p.get('note')}
        write_json(directory / name, {'schema': 2, 'relays': rows, 'notes': notes})
        return directory / name

    def set_pointer(self, port, pointer):
        path = self.pointer_path(port)
        if pointer:
            write_json(path, pointer)
        else:
            path.unlink(missing_ok=True)

    def recover(self):
        journal = self.root / 'pending.json'
        if not journal.exists():
            return
        pending = read_json(journal)
        shared_changed = pending.get('shared_changed', False)
        failures = []
        if shared_changed:
            try:
                self.backend.stop_shared()
            except (Error, OSError, subprocess.TimeoutExpired):
                raise Error('无法停止共享入口以回滚；事务记录已保留。') from None
        services = [p for p in pending['ports'] if p not in pending.get('metadata_only', [])]
        for port in services:
            try:
                self.backend.apply(int(port), None)
            except Exception:
                failures.append(str(port))
        if failures:
            raise Error('回滚尚未完成，受影响端口：' + ', '.join(failures) + '；事务记录已保留，请修复后再次运行菜单。')
        for port in pending['ports']:
            self.set_pointer(int(port), pending['old'].get(str(port)))
        for port in services:
            pointer = pending['old'].get(str(port))
            if pointer:
                try:
                    self.backend.apply(int(port), self.row(port, pointer))
                except (Error, OSError, subprocess.TimeoutExpired):
                    failures.append(str(port))
        if failures:
            raise Error('回滚时未能恢复端口 ' + ', '.join(failures) + '；事务记录已保留。')
        if shared_changed:
            try:
                self.start_shared(self.prepare_shared(self.pointers()))
            except (Error, OSError, subprocess.TimeoutExpired):
                raise Error('回滚时未能恢复共享入口；事务记录已保留。') from None
        journal.unlink()

    def shared_entries(self, pointers):
        entries = []
        for port, pointer in sorted(pointers.items(), key=lambda item: int(item[0])):
            if pointer:
                row = self.row(port, pointer)
                if row.get('enabled') and row.get('shared'):
                    entries.append((row, self.revision(port, pointer)))
        return entries

    def prepare_shared(self, pointers):
        from access import AccessError
        from entrance_profiles import udp_only
        from shared_access import render_group
        entries = self.shared_entries(pointers)
        if not entries:
            return None, []
        try:
            config = render_group(entries)
        except AccessError as exc:
            raise Error(str(exc)) from None
        with tempfile.TemporaryDirectory(prefix='relay-check-') as folder:
            candidate = Path(folder) / 'shared.json'
            atomic(candidate, config)
            try:
                result = subprocess.run([str(self.access_binary), 'check', '-c', str(candidate)],
                                        capture_output=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                raise Error('共享入口配置验证未完成。') from None
            if result.returncode:
                raise Error('共享入口配置验证失败。')
        ports = [(row['access']['port'], udp_only(row['access'])) for row, _ in entries]
        ports.extend((row['access']['socks5']['port'], False) for row, _ in entries if 'socks5' in row['access'])
        ports.extend((row['port'], False) for row, _ in entries if row.get('lite'))
        return config, ports

    def start_shared(self, prepared):
        from shared_access import CONFIG
        config, ports = prepared
        path = self.root / CONFIG
        if config is None:
            path.unlink(missing_ok=True)
        else:
            atomic(path, config)
        self.backend.start_shared(ports)

    def restart_installed(self):
        pointers = self.pointers()
        shared = self.prepare_shared(pointers)
        if shared[1]:
            self.backend.stop_shared()
        lite = []
        for port, pointer in pointers.items():
            row = self.row(port, pointer)
            if row.get('lite'):
                lite.append(int(port))
            else:
                self.backend.apply(int(port), row)
        if lite:
            self.backend.retire_local_units(lite)
        if shared[1]:
            self.start_shared(shared)

    def apply(self, changes, verify=True, *, notes=None, private_notes=None, access_only=False):
        """Prepare every revision first, journal, atomically switch per-port, rollback."""
        notes = {port: normalize_note(value) for port, value in (notes or {}).items()}
        old = self.pointers()
        private_notes = private_notes or {}
        self.backup('delete' if all(v is None for v in changes.values()) else 'auto', pointers=old)
        prepared = {}
        metadata_only = set()
        retire = []
        release_loopback = False
        verify_after_start = []
        verify_dns = []
        for port, row in changes.items():
            previous = self.row(port, old[str(port)]) if str(port) in old else None
            if row is not None and previous == row and port in notes:
                pointer = old[str(port)].copy()
                pointer.pop('note', None)
                pointer.pop('private_note', None)
                if notes[port]:
                    pointer['note'] = notes[port]
                    if private_notes.get(port):
                        pointer['private_note'] = True
                prepared[str(port)] = pointer
                metadata_only.add(str(port))
                continue
            if row is None:
                prepared[str(port)] = None
                continue
            row = copy.deepcopy(validate(row))
            if row.get('lite'):
                if not previous or not previous.get('lite'):
                    retire.append(port)
            elif row['enabled'] and previous and previous.get('lite') and previous['enabled']:
                # The shared core must release its local SOCKS port before 3proxy starts.
                release_loopback = True
            if row['enabled']:
                if access_only:
                    if not previous or dict(row, access=previous.get('access')) != previous or 'resolved_ip' not in previous:
                        raise Error('入口更新不能同时更改中转线路。')
                else:
                    row['resolved_ip'] = resolve(row['upstream_host'])
                test_dns = False
                if (row.get('access') or {}).get('exit_dns'):
                    from exit_dns import needs_test
                    test_dns = needs_test(row, previous)
                    if test_dns:
                        verify_dns.append(row)
                if not row.get('lite'):
                    check_config(row, self.binary)
                elif verify:
                    if not previous or any(previous.get(k) != row[k] for k in
                            ('resolved_ip', 'upstream_port', 'upstream_user', 'upstream_password')):
                        socks_auth(row['resolved_ip'], row['upstream_port'], row['upstream_user'], row['upstream_password'])
                    if not test_dns:
                        verify_after_start.append(row)
            pointer = {'revision': uuid.uuid4().hex}
            note = notes.get(port, old.get(str(port), {}).get('note'))
            if note:
                pointer['note'] = note
                if private_notes.get(port, old.get(str(port), {}).get('private_note')):
                    pointer['private_note'] = True
            directory = self.revision(port, pointer)
            write_json(directory / 'relay.json', row)
            if row['enabled']:
                if not row.get('lite'):
                    atomic(directory / '3proxy.cfg', render(row, self.log))
                if row.get('access'):
                    from access import render as render_access
                    atomic(directory / 'certificate.pem', row['access']['certificate'])
                    atomic(directory / 'private-key.pem', row['access']['private_key'])
                if row.get('access') and not row.get('lite'):
                    atomic(directory / 'access.json', render_access(row, directory))
                    try:
                        result = subprocess.run([str(self.access_binary), 'check', '-c', str(directory / 'access.json')], capture_output=True, timeout=15)
                    except (OSError, subprocess.TimeoutExpired):
                        raise Error('双模式核心未安装或配置验证超时。') from None
                    if result.returncode:
                        raise Error('双模式入口配置检查失败；原中转未变。')
                for kind in (() if row.get('lite') else ('relay', 'service', 'access')):
                    log = self.log / (kind + '-' + str(port) + '.log')
                    log.touch(mode=0o600, exist_ok=True)
                    os.chmod(log, 0o600)
            if previous and previous.get('resolved_ip') == row.get('resolved_ip') and all(
                    previous[key] == row[key] for key in ('upstream_host', 'upstream_port', 'upstream_user', 'upstream_password')):
                old_cache = self.revision(port, old[str(port)]) / 'exit-location.json'
                if old_cache.is_file():
                    try:
                        write_json(directory / 'exit-location.json', read_json(old_cache))
                    except (Error, OSError):
                        pass
            prepared[str(port)] = pointer
        future = {**old, **prepared}
        shared_changed = any(
            row and row['enabled'] and row.get('shared')
            for port, row in changes.items() if str(port) not in metadata_only
        ) or any(
            row['enabled'] and row.get('shared')
            for row in (self.row(p, old[p]) for p in prepared if p in old and p not in metadata_only)
        )
        shared = self.prepare_shared(future) if shared_changed else None
        # A new independent listener may need a port currently held by the
        # shared process. Otherwise keep serving the group during verification.
        stop_early = release_loopback or shared_changed and not access_only and any(
            row and row['enabled'] and row.get('access') and not row.get('shared')
            for row in changes.values())
        pending = {'old': old, 'ports': list(prepared), 'shared_changed': stop_early,
                   'metadata_only': sorted(metadata_only)}
        write_json(self.root / 'pending.json', pending)
        try:
            if stop_early:
                self.backend.stop_shared()
            if retire:
                self.backend.retire_local_units(retire)
            for port, pointer in prepared.items():
                self.set_pointer(int(port), pointer)
            for port, pointer in prepared.items():
                if port in metadata_only:
                    continue
                row = self.row(port, pointer) if pointer else None
                if row and row.get('lite'):
                    continue
                if row and (port not in old or self.row(port, old[port]).get('lite')):
                    log = self.log / f'relay-{port}.log'
                    if log.is_file() and log.stat().st_size:
                        with log.open('ab') as stream:
                            stream.write(b'\n# relay generation\n')
                if access_only:
                    self.backend.refresh_access(int(port), row)
                else:
                    self.backend.apply(int(port), row)
                if verify and row and row['enabled']:
                    ip, _ = self.verify(row)
                    if row.get('access'):
                        self.cache_verified(row, pointer, ip)
            if shared_changed:
                if not stop_early:
                    pending['shared_changed'] = True
                    write_json(self.root / 'pending.json', pending)
                    self.backend.stop_shared()
                self.start_shared(shared)
            for row in verify_after_start:
                ip, _ = self.verify(row)
                self.cache_verified(row, prepared[str(row['port'])], ip)
            for row in verify_dns:
                from diagnostics import local_entrance
                from entrance_profiles import modes
                try:
                    ip, _ = local_entrance(self, row, modes(row['access'])[0])
                except Exception:
                    raise Error('所选 DNS 的入口、落地和出口联合验证失败。请检查线路或换一个 DNS。') from None
                self.cache_verified(row, prepared[str(row['port'])], ip)
            (self.root / 'pending.json').unlink()
        except Exception as exc:
            try:
                self.recover()
            except Error as rollback:
                raise rollback from exc
            raise Error('操作失败，已自动回滚到旧配置。' + (str(exc) if isinstance(exc, Error) else '')) from exc

    def restore(self, path, *, missing_only=False):
        data = read_json(path)
        if (not isinstance(data, dict) or not isinstance(data.get('relays'), list)
                or not ((data.get('schema') == 1 and set(data) == {'schema', 'relays'})
                        or (data.get('schema') == 2 and set(data) == {'schema', 'relays', 'notes'}
                            and isinstance(data['notes'], dict)))):
            raise Error('备份格式无效。')
        desired = {}
        for row in data['relays']:
            validate(row)
            if row['port'] in desired:
                raise Error('备份中存在重复端口。')
            desired[row['port']] = row
        notes = data.get('notes', {})
        if set(notes) - set(map(str, desired)) or any(
                not isinstance(v, dict) or set(v) != {'text', 'private'} or not isinstance(v['text'], str)
                or type(v['private']) is not bool for v in notes.values()):
            raise Error('备份中的备注无效。')
        current = {row['port']: row for row in self.rows()}
        old = self.pointers()
        if missing_only:
            from certificates import for_new
            desired = {p: row for p, row in desired.items() if p not in current}
            for row in desired.values():
                if row.get('access') and row['access'].get('certificate_trust') == 'system':
                    from access import AccessError
                    try:
                        updated = for_new(self, row['access'])
                    except AccessError as exc:
                        raise Error(str(exc)) from None
                    if updated['server_name'] != row['access']['server_name']:
                        raise Error('原域名与当前证书不一致，请先核对域名。')
                    row['access'] = updated
            reserved = {r['access']['port'] for r in current.values() if r.get('access')}
            if any(r.get('access') and r['access']['port'] in reserved for r in desired.values()):
                raise Error('原公网端口已被其他节点使用，已取消恢复。')
        extra_ports = [r['access']['socks5']['port'] for r in
                       ({**current, **desired} if missing_only else desired).values() if (r.get('access') or {}).get('socks5')]
        if len(set(extra_ports)) != len(extra_ports):
            raise Error('独立 SOCKS5 端口冲突，已取消恢复。')
        restore_notes, private_notes = {}, {}
        for p, row in desired.items():
            present = old.get(str(p), {}).get('note', '')
            # Legacy backups have no names. Never inherit a different relay's name.
            if data['schema'] == 1 and current.get(p) == row:
                continue
            value = notes.get(str(p), {})
            note = normalize_note(value.get('text', ''))
            private = value.get('private', False)
            if (note != present or current.get(p) != row
                    or bool(old.get(str(p), {}).get('private_note')) != private):
                restore_notes[p], private_notes[p] = note, private
        affected = desired.keys() if missing_only else current.keys() | desired.keys()
        changes = {p: desired.get(p) for p in affected if current.get(p) != desired.get(p) or p in restore_notes}
        if changes:
            self.apply(changes, notes=restore_notes, private_notes=private_notes)
        return len(changes)

    def run(self, port):
        row = self.row(port)
        if not row['enabled'] or row.get('lite'):
            raise Error('此端口未启用独立的 3proxy 服务。')
        directory = self.revision(port, read_json(self.pointer_path(port)))
        config = directory / '3proxy.cfg'
        if config.read_text(encoding='utf-8') != render(row, self.log):
            raise Error('生成配置与保存数据不一致，拒绝启动。')
        # Keep rollback-compatible files intact and validate them above. The
        # Linux service can read a private, anonymous file across exec without
        # exposing passwords in argv or leaving a second configuration on disk.
        with tempfile.TemporaryFile() as stream:
            stream.write(render(row, self.log, runtime=True).encode('utf-8'))
            stream.seek(0)
            fd = stream.fileno()
            path = '/proc/self/fd/' + str(fd)
            if not os.path.isfile(path):
                # A host without procfs can still run the checked legacy file.
                path = str(config)
            else:
                os.set_inheritable(fd, True)
            os.execv(str(self.binary), [str(self.binary), path])

    def run_access(self, port):
        from access import render as render_access
        row = self.row(port)
        if not row['enabled'] or not row.get('access') or row.get('shared'):
            raise Error('双模式入口未启用。')
        directory = self.revision(port, read_json(self.pointer_path(port)))
        config = directory / 'access.json'
        if config.read_text(encoding='utf-8') != render_access(row, directory):
            raise Error('双模式配置与保存数据不一致，拒绝启动。')
        if (directory / 'private-key.pem').read_text() != row['access']['private_key'] or (directory / 'certificate.pem').read_text() != row['access']['certificate']:
            raise Error('双模式证书与保存数据不一致，拒绝启动。')
        os.execv(str(self.access_binary), [str(self.access_binary), 'run', '-c', str(config)])

    def run_shared(self):
        from shared_access import CONFIG, render_group
        entries = self.shared_entries(self.pointers())
        path = self.root / CONFIG
        if not entries or path.read_text(encoding='utf-8') != render_group(entries):
            raise Error('共享入口配置与保存数据不一致，拒绝启动。')
        for row, directory in entries:
            for name, key in (('private-key.pem', 'private_key'), ('certificate.pem', 'certificate')):
                if (directory / name).read_text() != row['access'][key]:
                    raise Error('共享入口证书与保存数据不一致，拒绝启动。')
        os.execv(str(self.access_binary), [str(self.access_binary), 'run', '-c', str(path)])


def ask(prompt, default=None):
    value = input(prompt + ((' [' + str(default) + ']') if default is not None else '') + '：').strip()
    return value or default or ''


def ask_note():
    return normalize_note(ask('节点备注（回车跳过；有备注时会加入分享名称）'))


def confirm(prompt, default=False):
    value = input(prompt + (' [Y/n]：' if default else ' [y/N]：')).strip().lower()
    return value in ('y', 'yes') or (not value and default)


def number(prompt, default=None):
    value = ask(prompt, default)
    if not value.isdecimal():
        raise Error('请输入数字。')
    return int(value)


def parse_upstream(value):
    """A complete provider line; never include it in exception messages."""
    from urllib.parse import unquote, urlsplit
    try:
        if not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError()
        if value.startswith(('socks5://', 'socks5h://')):
            url = urlsplit(value)
            if url.path not in ('', '/') or url.query or url.fragment or not url.username or url.password is None:
                raise ValueError()
            address, port, user, password = url.hostname, url.port, unquote(url.username), unquote(url.password)
        else:
            if value.startswith('['):
                end = value.index(']:')
                address = value[1:end]
                port, user, password = value[end + 2:].split(':', 2)
            else:
                address, port, user, password = value.split(':', 3)
            port = int(port)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError()
        address = host(address)
        credential(user, '上游账号')
        credential(password, '上游密码')
        if user == '*':
            raise ValueError()
        return dict(upstream_host=address, upstream_port=port, upstream_user=user, upstream_password=password)
    except (Error, ValueError, TypeError, AttributeError):
        raise Error('整条 SOCKS5 格式无效。使用 IP:端口:账号:密码，或 socks5://账号:密码@IP:端口；IPv6 用 [地址]:端口:账号:密码。') from None


def upstream_row(manager, line, previous=None):
    old = previous or {}
    row = parse_upstream(line)
    port = old.get('port') or manager.allocate()
    row.update(port=port, client_user=old.get('client_user', 'client' + str(port - FIRST + 1).zfill(2)),
               client_password=old.get('client_password', secrets.token_urlsafe(24)),
               sources=old.get('sources', ['127.0.0.1']), bind=old.get('bind', '127.0.0.1'), enabled=True)
    if old.get('resolved_ip') and old.get('upstream_host') == row['upstream_host']:
        row['resolved_ip'] = old['resolved_ip']
    if old.get('access'):
        row['access'] = copy.deepcopy(old['access'])
    for key in ('shared', 'lite', 'previous_mode'):
        if key in old:
            row[key] = old[key]
    validate(row)
    return row


def pasted_row(manager, previous=None):
    row = upstream_row(manager, getpass.getpass('粘贴整条 SOCKS5 信息（隐藏输入，密码中的冒号保留）：'), previous)
    print('正在检测上游代理...')
    row['resolved_ip'] = resolve(row['upstream_host'])
    exit_ip, duration = health(row['resolved_ip'], row['upstream_port'], row['upstream_user'], row['upstream_password'], manager.ip_url)
    print('上游连接成功！出口 IP：' + exit_ip + '，完整出口检测耗时 ' + str(duration) + ' ms（不是 ping）。')
    return row


def new_row(manager, previous=None, local_tuic=False):
    old = previous or {}
    local_tuic = local_tuic or bool(old.get('access'))
    port = old.get('port') or manager.allocate()
    row = {'port': port,
           'upstream_host': host(ask('请输入上游 SOCKS5 IP/域名', old.get('upstream_host'))),
           'upstream_port': number('请输入上游端口', old.get('upstream_port')),
           'upstream_user': ask('请输入上游用户名', old.get('upstream_user'))}
    password = getpass.getpass('请输入上游密码' + ('（回车保留）' if previous else '') + '：')
    row['upstream_password'] = password or old.get('upstream_password', '')
    if confirm('手动指定客户端账号密码？'):
        row['client_user'] = ask('客户端账号', old.get('client_user', 'client' + str(port - FIRST + 1).zfill(2)))
        password = getpass.getpass('客户端密码' + ('（回车保留）' if previous else '') + '：')
        row['client_password'] = password or old.get('client_password', '')
    else:
        row['client_user'] = old.get('client_user', 'client' + str(port - FIRST + 1).zfill(2))
        row['client_password'] = old.get('client_password', secrets.token_urlsafe(24))
    if local_tuic:
        row['sources'], row['bind'] = ['127.0.0.1'], '127.0.0.1'
        print('内部中转仅监听 VPS 本机，不需要开放原生 SOCKS5 公网端口。')
    else:
        sources = ask('允许来源 IPv4/CIDR（逗号分隔；* 允许公网，默认仅本机）', ','.join(old.get('sources', ['127.0.0.1'])))
        row['sources'] = [x.strip() for x in sources.split(',')]
        row['bind'] = ask('监听 IPv4（可填 WireGuard 地址）', old.get('bind', '0.0.0.0'))
    row['enabled'] = True
    if old.get('access'):
        row['access'] = copy.deepcopy(old['access'])
    for key in ('shared', 'lite', 'previous_mode'):
        if key in old:
            row[key] = old[key]
    validate(row)
    if '*' in row['sources']:
        print('警告：SOCKS5 本身不加密，公网传输会暴露账号密码和流量。建议通过 WireGuard 访问，并限制来源 IP。')
        if not confirm('确认允许所有来源使用账号密码连接？'):
            raise Error('已取消。')
    print('正在检测上游代理...')
    try:
        row['resolved_ip'] = resolve(row['upstream_host'])
        exit_ip, latency = health(row['resolved_ip'], row['upstream_port'], row['upstream_user'], row['upstream_password'], manager.ip_url)
        print('上游连接成功！出口 IP：' + exit_ip + '，完整出口检测耗时 ' + str(latency) + ' ms（不是 ping）。')
    except Error as exc:
        print(str(exc))
        if not confirm('上游不可用，是否保存为未启用状态？'):
            raise Error('已取消。')
        row['enabled'] = False
    print('VPS 端口：' + str(port) + '，客户端账号：' + row['client_user'] + '，密码：********')
    if not confirm('是否保存并' + ('启用' if row['enabled'] else '保持停用') + '？', True):
        raise Error('已取消。')
    return row


def vps_address(row):
    if row['bind'] != '0.0.0.0':
        return row['bind']
    try:
        result = subprocess.run(['ip', '-j', '-4', 'addr', 'show', 'scope', 'global'],
                                capture_output=True, text=True, timeout=5)
        for interface in json.loads(result.stdout):
            for item in interface.get('addr_info', []):
                address = ipaddress.ip_address(item.get('local', ''))
                if address.version == 4 and address.is_global:
                    return str(address)
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        pass
    return None


def public_address(manager, detect=True, fallback=None):
    path = manager.root / 'public-address.json'
    if path.exists():
        return host(read_json(path)['address'])
    if fallback:
        return host(fallback)
    address = vps_address({'bind': '0.0.0.0'})
    if not detect:
        if not address:
            raise Error('请先在 VPS 的 sb1 菜单 20 设置公网 IP 或域名。')
        return address
    if not address:
        # NAT hosts need an address discovery request. No credentials are sent.
        env = {k: v for k, v in os.environ.items() if k.lower() not in {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}}
        try:
            result = subprocess.run(['curl', '-q', '--silent', '--fail', '--noproxy', '*', '--proto', '=https',
                                     '--max-time', '8', '--max-filesize', '128', IP_URL], capture_output=True, text=True, timeout=10, env=env)
            candidate = ipaddress.ip_address(result.stdout.strip())
            if result.returncode == 0 and candidate.is_global:
                address = str(candidate)
        except (ValueError, OSError, subprocess.TimeoutExpired):
            pass
    if not address:
        raise Error('无法自动识别 VPS 公网地址。菜单 20 设置公网 IP/域名后重新导出；已保存的中转不受影响。')
    write_json(path, {'address': address})
    return address


def export_dual(manager, refresh=False, *, cached_only=False):
    from access import AccessError, configs
    rows = manager.rows(with_note=True)
    address = public_address(manager)
    locations = manager.exit_locations(rows, refresh=refresh, cached_only=cached_only)
    try:
        files = configs(rows, address, locations)
    except AccessError as exc:
        raise Error(str(exc)) from None
    directory = manager.root / 'exports' / 'dual'
    for name, contents in files.items():
        atomic(directory / name, contents)
    # Revoke stale exported configurations when a protocol is switched off.
    for name in ('v2rayn-tcp.json', 'v2rayn-tuic.json', 'v2rayn-hysteria2.json', 'HY2-普通链接.txt', 'AnyTLS-普通链接.txt'):
        if name not in files:
            (directory / name).unlink(missing_ok=True)
    # Keep QR snapshots already requested by the user in sync with credentials
    # and certificate changes, without generating images for every unused node.
    from tuic_qr import build, png
    rows = {row['port']: row for row in rows if row['enabled'] and row.get('access')}
    for path in directory.glob('TUIC-*-二维码.png'):
        match = re.fullmatch(r'TUIC-(2[0-9]{4})-二维码\.png', path.name)
        if not match or not path.is_file():
            continue
        row = rows.get(int(match.group(1)))
        if row and row['access'].get('certificate_trust') == 'system' and row['access'].get('profile') != 'hysteria2-only':
            _, code = build(row, address, locations)
            atomic(path, png(code))
        else:
            path.unlink()
    atomic(directory / '使用说明.txt', '\n'.join([
        '加密入口使用说明',
        'AnyTLS 与 TUIC 共用证书。公共 CA 可直接复制 anytls://，自签证书请使用 v2rayN 内部链接或完整 YAML/JSON。',
        '通过 SSH/SFTP 下载本目录，配置含客户端凭据，勿公开或上传共享。',
        '节点名称包含实测 SOCKS5 出口 IP 和国家/地区。出口变化后，菜单 18 重新检测并导出。',
        'Clash Verge：导入本地 clash-dual.yaml 并启用；列表只包含当前开启的协议。',
        '菜单 25 可切换 AnyTLS 或 SS，也可选择仅 TUIC 或仅 Hysteria 2；切换后重新导入文件或链接。HY2 使用 v2rayn-hysteria2.json 或 HY2-普通链接.txt。',
        'v2rayN：复制 v2rayN-一键导入.txt 的全部内容，从剪贴板导入两种模式。TUIC 使用保留证书的内部分享格式，需支持 ConfigVersion 4。',
        '旧版 v2rayN 不支持内部链接时，TUIC 添加自定义配置，选择 v2rayn-tuic.json，核心选择 sing-box 1.14.2 或兼容更新版，Socks 端口留空，再启用。',
        'TUIC-普通链接.txt 是常见 tuic:// 格式。使用本项目自签证书时，导入短链接还需在节点证书/Cert 字段粘贴对应 TUIC-端口-证书.pem 全文；不要关闭证书验证。',
        'v2rayN 自定义配置的本地 SOCKS5 端口及账号密码见连接信息.txt。导入单节点链接时，本地端口沿用 v2rayN 设置。',
        '同一套多端口配置只运行一个客户端，避免本机端口冲突。新增、删除或改密码后，菜单 18 重新导出并导入。',
        '自签模式通过配置内证书验证；MiSub/小火箭分发请先用菜单 22 配置域名证书，再使用普通 tuic:// 链接。私钥保留在 VPS，不包含在客户端文件中。',
        '公网入口同时需要允许对应 TCP 和 UDP 端口。云安全组由服务商控制；本程序不关闭防火墙或更改现有服务。',
        '电脑 → 加密入口 → VPS 中转 → 固定上游 SOCKS5 → 网站；没有直连回退。',
        '应用 UDP 转发不启用。TUIC 使用 UDP 传输 TCP 请求。真实速度需要在青岛客户端用同一下载目标对比。',
        '']))
    print('客户端文件已生成：' + str(directory) + '（仅 root 可读）')
    print('Clash Verge 导入 clash-dual.yaml；v2rayN 的 TCP 分享链接及 TUIC 导入说明见连接信息.txt。')
    return directory


def add_access(manager, row, shared):
    from access import AccessError, generate
    from entrance_profiles import set_profile
    from certificates import new_material
    if not manager.access_binary.is_file():
        raise Error('双模式核心尚未安装，请先运行新版一键安装命令。')
    try:
        front = generate(manager.rows(), row['port'], new_material(manager))
        row['access'] = set_profile(front, 'anytls')
    except AccessError as exc:
        raise Error(str(exc)) from None
    if shared:
        row['shared'] = True


def enable_dual(manager, row=None):
    from shared_access import switch
    if not manager.access_binary.is_file():
        raise Error('双模式核心尚未安装，请先运行新版一键安装命令。')
    if row and row.get('access') and row['enabled']:
        print('此节点已启用加密入口。可在菜单 26 更改运行方式。')
        export_dual(manager)
        show_connection(row, manager)
        return
    mode, note = None, ''
    if row is None or not row.get('access'):
        if any(existing['enabled'] and existing.get('shared') for existing in manager.rows()):
            print('选择共享或极简会重启现有共享入口，组内连接可能短暂断开。')
        mode = choose_topology(default='3' if row is None else '1')
        if mode == '0':
            return
        if row is None:
            note = ask_note()
            row = pasted_row(manager)
    row = copy.deepcopy(row)
    row['bind'], row['sources'] = '127.0.0.1', ['127.0.0.1']
    row['enabled'] = True
    if mode is not None:
        add_access(manager, row, mode in ('1', '3'))
        if mode == '3':
            row = switch(row, 'lite')
    elif row.get('shared'):
        print('重新启用会重启共享入口，组内连接可能短暂断开。')
    manager.apply({row['port']: row}, notes={row['port']: note} if note else None)
    export_dual(manager)
    show_connection(manager.row(row['port'], with_note=True), manager)


def show_socks5(row, address):
    from socks_entry import links
    extra = row['access']['socks5']
    values = links(row, address)
    print(f"独立 SOCKS5 {extra['port']}/TCP（明文） | 允许来源 " + ', '.join(extra['sources']))
    if not values:
        print('节点已暂停，恢复后可查看连接信息。')
        return
    print('SOCKS5 链接\n' + values['url'] + '\n地址:端口:账号:密码\n' + values['line'] + '\nv2rayN 导入\n' + values['v2rayn'])
    print('请仅对允许的来源放行该 TCP 端口。不要开放内部 2xxxx 端口。')


def configure_dns(manager, row):
    from exit_dns import OPTIONS, change, label
    if not row.get('access'):
        raise Error('原生 SOCKS5 不经过 sing-box，请先用菜单 19 启用加密入口。')
    print('当前目标 DNS：' + label(row['access']))
    keys = {}
    for index, (key, name) in enumerate(OPTIONS.items(), 1):
        keys[str(index)] = key
        print(f'{index}. {name}')
    print('0. 返回\n未列出地区可跟随落地。就近不限定国家。墨西哥用 Plan9，印尼用 GI，其他城市用 dnscry.pt。服务商可见查询域名，仅处理收到的域名（IPv4）。')
    choice = ask('选择目标 DNS', '0')
    if choice == '0':
        return
    if choice not in keys:
        raise Error('请选择列表中的编号。')
    front = change(row['access'], keys[choice])
    if front == row['access']:
        print('设置未变。')
        return
    if row['enabled'] and not confirm('将重启本入口，共享组内连接也可能短暂中断。确认更改？'):
        return
    manager.apply({row['port']: dict(row, access=front)}, verify=False, access_only=True)
    print('目标 DNS 已保存：' + label(front) + ('。' if row['enabled'] else '，将在启用时验证。'))


def configure_socks5(manager, row):
    from access import AccessError
    from socks_entry import change
    if not row.get('access'):
        raise Error('原生节点无需附加入口。请先用菜单 19 启用加密入口。')
    extra = row['access'].get('socks5')
    print('独立 SOCKS5 使用明文账密。建议仅在可信网络使用。')
    if extra:
        print('当前端口 ' + str(extra['port']) + '，允许来源 ' + ', '.join(extra['sources']))
    print('1. 开启或修改允许来源\n2. 查看链接\n3. 重置密码\n4. 关闭并作废链接\n0. 返回')
    choice = ask('请选择', '0')
    if choice == '0':
        return
    if choice not in ('1', '2', '3', '4'):
        raise Error('请选择 0–4。')
    if choice != '1' and not extra:
        raise Error('该节点尚未开启独立 SOCKS5。')
    if choice != '2':
        sources = ask('允许的来源 IPv4/CIDR，多个用逗号分隔', ','.join(extra['sources']) if extra else '') if choice == '1' else ''
        try:
            changed = change(manager, row, {'1': 'enable', '3': 'rotate', '4': 'off'}[choice], sources)
        except AccessError as exc:
            raise Error(str(exc)) from None
        if changed != row:
            if row.get('shared') and row['enabled']:
                print('更新共享入口时组内连接可能短暂中断。')
            if not confirm('重置或关闭后旧链接作废。确认更改独立 SOCKS5？'):
                return
            manager.apply({row['port']: changed}, verify=False, access_only=True)
            row = changed
        if choice == '4':
            print('独立 SOCKS5 已关闭，请清理对应的防火墙规则。')
            return
    show_socks5(row, public_address(manager) if row['enabled'] else None)


def show_connection(row, manager=None, locations=None):
    if row.get('access'):
        from access import configs, METHOD
        from shared_access import MODES, topology
        address = public_address(manager) if manager else vps_address({'bind': '0.0.0.0'})
        if not address:
            raise Error('尚未识别 VPS 公网地址，请设置后重新查看。')
        front = row['access']
        from entrance_profiles import PROFILES, profile, udp_only
        print('\n加密入口：' + address + ':' + str(front['port']) + '（' + PROFILES[profile(front)] + '）')
        print('内部中转编号：' + str(row['port']) + '；状态：' + ('启用' if row['enabled'] else '停用')
              + '；运行方式：' + MODES[topology(row)])
        print('本机账号：' + row['client_user'] + '；本机密码：' + row['client_password'])
        if profile(front) == 'compat':
            print('SS 方法：' + METHOD + '\nSS 密钥：' + front['ss_password'])
        elif profile(front) == 'anytls':
            print('AnyTLS 密码：' + front['anytls_password'])
        if profile(front) != 'hysteria2-only':
            print('TUIC UUID：' + front['uuid'] + '\nTUIC 密码：' + front['tuic_password'])
        else:
            print('Hysteria 2 密码：' + front['hy2_password'])
        if row['enabled']:
            if manager is not None and locations is None:
                locations = manager.exit_locations([row])
            print(configs([row], address, locations)['连接信息.txt'])
            if front.get('socks5'):
                show_socks5(row, address)
        print('请允许云安全组/防火墙中的 ' + str(front['port']) + ('/TCP 和 ' + str(front['port']) if not udp_only(front) else '') + '/UDP；不要开放内部中转端口。')
        return
    # Detect local public IPv4 without any direct external HTTP/IP probe.
    address = vps_address(row)
    while not address:
        try:
            address = host(ask('未发现网卡公网 IPv4（可能使用 NAT），请输入 VPS 公网 IP/域名'))
        except Error as exc:
            print(str(exc))
    print('\n========================================\nSOCKS5 中转保存成功' + ('（已启用且出口验证成功）' if row['enabled'] else '（未启用）'))
    print('VPS 地址：' + address + '\nVPS 端口：' + str(row['port']))
    print('客户端账号：' + row['client_user'] + '\n客户端密码：' + row['client_password'])
    print('连接格式：\n' + address + ':' + str(row['port']) + ':' + row['client_user'] + ':' + row['client_password'])
    print('========================================\n凭据只在此终端显示，请妥善保存。')
    if row['bind'] == '127.0.0.1':
        print('这是 VPS 本机入口。选择菜单 14 导出 TUIC 客户端配置后，再连接电脑本机的对应端口。')


def show_all_connections(manager):
    rows = manager.rows(with_note=True)
    if not rows:
        print('暂无中转。')
        return
    print('全部中转连接信息与账密，共 ' + str(len(rows)) + ' 条。仅在 root 私有终端查看。')
    locations = manager.exit_locations(rows)
    for index, row in enumerate(rows, 1):
        print('\n========== 第 ' + str(index) + ' 条 / 中转编号 ' + str(row['port']) + ' ==========')
        show_connection(row, manager, locations)
    print('\n以上包含连接秘密，请勿公开。TUIC 短链接需要配套证书；一键导入文件已包含证书信任。')


def show_tuic_qr(manager):
    from access import system_trust
    rows = [row for row in manager.rows() if row['enabled'] and row.get('access')]
    if not rows:
        raise Error('暂无启用的双模式节点，请先添加节点。')
    row = rows[0] if len(rows) == 1 else select_row(manager)
    if not row['enabled'] or not row.get('access'):
        raise Error('请选择已启用的双模式节点。')
    if row['access'].get('profile') == 'hysteria2-only':
        raise Error('此节点未启用 TUIC，请用菜单 16 或后台详情查看 HY2 链接。')
    if not system_trust(row['access']):
        raise Error('手机扫码请先用菜单 22 配置公共 CA 域名证书。')
    return '/nodes/' + str(row['port']) + '/qr'


def export_tuic(manager):
    from client_config import ConfigError, export_configs, parse_tuic
    print('复用本 VPS 已有 TUIC v5；不安装或修改 TUIC 服务。链接仅用于本次导出，不另存原始链接。')
    try:
        node = parse_tuic(getpass.getpass('粘贴现有 TUIC v5 分享链接（隐藏输入，可直接粘贴）：'))
        allow_insecure = False
        if node['insecure']:
            print('此链接关闭了 TLS 证书验证，存在服务器冒充风险。建议使用受信任证书并重新导出链接。')
            allow_insecure = confirm('仍按原链接关闭证书验证导出？')
        rows = manager.rows()
        configs = export_configs(rows, node, allow_insecure=allow_insecure)
    except ConfigError as exc:
        raise Error(str(exc)) from None
    directory = manager.root / 'exports' / ('tuic-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:8])
    for name, contents in configs.items():
        atomic(directory / name, contents)
    lines = ['TUIC 加速使用说明', '这些文件含 TUIC 和中转客户端凭据，请只用 SSH/SFTP 下载到自己电脑，勿上传、分享或开启公网订阅服务。',
             'Clash Verge：导入本地 clash-verge.yaml 配置并启用。',
             'v2rayN：添加自定义配置服务器，选择 v2rayn-sing-box.json，核心选 sing-box（1.12 或更新稳定版），Socks 端口留空，再启用配置。',
             '每个 SOCKS5 本地端口固定一个出口，使用下面的账号密码；目标域名请选择通过代理解析。',
             '同一时刻仅用一个客户端运行这套配置，避免端口冲突。新增/删除/改密码后需重新导出并导入。', '']
    for row in rows:
        if row['enabled']:
            lines.append('SOCKS5 127.0.0.1:' + str(row['port']) + '  账号：' + row['client_user'] + '  密码：' + row['client_password'])
    lines += ['', '路径：电脑 → TUIC → VPS 本机 SOCKS5 → 固定上游SOCKS5 → 网站。',
              'TUIC 服务必须允许访问本机 127.0.0.1 对应端口；若原服务拒绝私网/本机访问，需要定向允许这些端口。',
              '测速需固定同一上游、同一下载目标和同一时段；本机验证不等于已经提高青岛到VPS的真实吞吐。']
    atomic(directory / '使用说明.txt', '\n'.join(lines) + '\n')
    print('导出完成：' + str(directory))
    print('通过现有 SSH/SFTP 下载该目录里的文件。Clash Verge 导入 clash-verge.yaml；v2rayN 导入 v2rayn-sing-box.json。')
    print('本地 SOCKS5：127.0.0.1:原端口（例如 20001），账号密码见私有使用说明。文件权限 600；没有上游供应商凭据。')


def select_row(manager):
    port = number('请输入 VPS 监听端口')
    if str(port) not in manager.pointers():
        raise Error('未找到此端口。')
    return manager.row(port)


def show_rows(manager):
    rows = manager.rows(with_note=True)
    shared = [r for r in rows if r['enabled'] and r.get('shared')]
    group_active, ready = False, set()
    if shared:
        from entrance_profiles import udp_only
        from shared_access import UNIT
        ports = [(r['access']['port'], udp_only(r['access'])) for r in shared]
        ports.extend((r['access']['socks5']['port'], False) for r in shared if 'socks5' in r['access'])
        ports.extend((r['port'], False) for r in shared if r.get('lite'))
        group_active, ready = manager.backend.shared_status(UNIT, ports)
    for i, row in enumerate(rows, 1):
        note = ' | 备注 ' + row['note'] if row.get('note') else ''
        active = row['enabled'] and (group_active if row.get('lite') else manager.backend.active(row['port']))
        bound = row['enabled'] and (row['port'] in ready if row.get('lite') else listening(row['port'], row['bind']))
        print(str(i) + '. 端口 ' + str(row['port']) + ' | 上游 ' + row['upstream_host'] + ':' + str(row['upstream_port'])
              + ' | 客户端 ' + row['client_user'] + ' | ' + ('启用' if row['enabled'] else '停用')
              + ' | 服务 ' + ('运行中' if active and row['enabled'] else '未运行')
              + ' | 监听 ' + ('是' if bound else '否') + note)
        if row.get('access'):
            from entrance_profiles import PROFILES, profile, udp_only
            from shared_access import MODES, topology, unit_for
            front = row['access']['port']
            chosen = profile(row['access'])
            if row['access'].get('exit_dns'):
                from exit_dns import label as dns_label
                print('   目标 DNS：' + dns_label(row['access']))
            if row.get('shared'):
                active = row['enabled'] and group_active
                owns = active and front in ready
            else:
                unit = unit_for(row)
                active = row['enabled'] and manager.backend.call('is-active', '--quiet', unit, required=False)
                owns = active and manager.backend.owns_listener(front, unit=unit, both=True, udp_only=udp_only(row['access']))
            layout = MODES[topology(row)]
            print('   ' + PROFILES[chosen] + ' 公网端口 ' + str(front) + ' | ' + layout + '入口 ' + ('运行中' if active else '未运行') + ' | ' + ('TCP/UDP' if not udp_only(row['access']) else 'UDP') + ' 监听 ' + ('是' if owns else '否'))
            extra = row['access'].get('socks5')
            if extra:
                number = extra['port']
                listening_extra = active and (number in ready if row.get('shared') else manager.backend.owns_listener(number, unit=unit))
                print(f'   独立 SOCKS5 {number}/TCP | 监听 ' + ('是' if listening_extra else '否') + ' | 允许来源 ' + ', '.join(extra['sources']))
            print('   TUIC 证书：' + ('公共 CA | 域名 ' + row['access']['server_name'] if row['access'].get('certificate_trust') == 'system' else '自签 | MiSub 分发请配置菜单 22'))
        else:
            print('   允许来源：' + ','.join(row['sources']) + ' | 绑定地址：' + row['bind'])
            if row['bind'] == '127.0.0.1' or row['sources'] == ['127.0.0.1']:
                print('   仅本机可访问，电脑不能直接连接此 SOCKS5；菜单 19 启用双模式。')


def test_row(manager, row):
    if not row['enabled']:
        print('端口 ' + str(row['port']) + '：未启用')
        return
    try:
        ip, latency = manager.verify(row)
        print('端口 ' + str(row['port']) + ' | 出口 IP ' + ip + ' | 连接成功 | 出口查询总耗时 ' + str(latency) + ' ms（VPS测量，不是青岛线路ping）')
    except Error as exc:
        print('端口 ' + str(row['port']) + ' | 连接失败 | ' + str(exc))


def choose_topology(default=None, revert=False):
    print('1. 共享 sing-box（保留 3proxy）\n2. 独立 sing-box（可单独重启）\n3. 极简（省一层本机转发，只显示当前连接，无逐条转发日志）')
    if revert:
        print('4. 还原极简节点原先的模式')
    print('0. 返回')
    while True:
        hint = {'1': '（回车选共享）', '3': '（回车选极简）'}.get(default, '')
        mode = ask('选择运行方式' + hint, default)
        if mode in ('0', '1', '2', '3') or (revert and mode == '4'):
            return mode
        print('请输入 1、2、3、4 或 0。' if revert else '请输入 1、2、3 或 0。')


def configure_topology(manager):
    from relay_picker import available, choose
    from shared_access import MODES, switch, topology
    with manager.lock(read_only=True):
        pointers = manager.pointers()
        rows = {p: manager.row(p, pointers[p], with_note=True) for p in sorted(pointers, key=int)}
        rows = {p: row for p, row in rows.items() if row.get('access')}
    if not rows:
        raise Error('暂无可调整的加密入口。')
    if available():
        ports = choose(list(rows.values()), layout=True)
    else:
        for port, row in rows.items():
            print(port + ' | ' + MODES[topology(row)])
        selection = ask('输入中转编号（如 20001,20002），输入 all 选择全部，0 返回')
        if selection == '0':
            return
        ports = list(map(int, rows)) if selection.lower() == 'all' else selected_ports(selection, rows)
    if not ports:
        return
    mode = choose_topology(revert=any(rows[str(p)].get('lite') for p in ports))
    if mode == '0':
        return
    target = {'1': 'shared', '2': 'independent', '3': 'lite', '4': 'revert'}[mode]
    with manager.lock():
        current = manager.pointers()
        if any(current.get(str(p)) != pointers[str(p)] for p in ports):
            raise Error('所选中转已变化，请重新选择。')
        changes = {}
        for port in ports:
            row = manager.row(port, current[str(port)])
            updated = switch(row, target)
            if updated != row:
                changes[port] = updated
        if not changes:
            print('所选入口无需调整。')
            return
        print('正在切换，所选入口及共享组的连接可能短暂断开。')
        manager.apply(changes, verify=target == 'lite')
    print('已切换 ' + str(len(changes)) + ' 个入口。原有链接可继续使用，无需重新导入。')


def selected_ports(value, available):
    ports = set(re.split(r'\s*[,，]\s*', value.strip()))
    if ports - available.keys():
        raise Error('请选择存在的中转端口，多个端口用逗号分隔。')
    return sorted(map(int, ports))


def prompt_delete_ports(rows):
    # Keep the existing input protocol for redirected stdin and basic terminals.
    for port, row in rows.items():
        print(port + ' | ' + (row.get('note') or '未备注') + ' | '
              + row['upstream_host'] + ':' + str(row['upstream_port']))
    selection = ask('输入要删除的中转端口（多个用逗号分隔，0 返回）')
    if selection == '0':
        return []
    ports = selected_ports(selection, rows)
    print('将删除 ' + '、'.join(str(port) + ('（' + rows[str(port)]['note'] + '）'
          if rows[str(port)].get('note') else '') for port in ports) + '。')
    if any(rows[str(port)].get('shared') for port in ports):
        print('删除会重启共享入口，组内连接可能短暂断开。')
    return ports if confirm('确认删除这 ' + str(len(ports)) + ' 条中转？') else []


def delete_relays(manager):
    from relay_picker import available, choose

    with manager.lock(read_only=True):
        pointers = manager.pointers()
        rows = {port: manager.row(port, pointers[port], with_note=True)
                for port in sorted(pointers, key=int)}
    if not rows:
        print('暂无可删除的中转。')
        return
    ports = choose(list(rows.values())) if available() else prompt_delete_ports(rows)
    if not ports:
        return
    with manager.lock():
        current = manager.pointers()
        if any(current.get(str(port)) != pointers[str(port)] for port in ports):
            raise Error('所选中转已变更，请重新选择。')
        manager.apply(dict.fromkeys(ports))
    print('已删除 ' + str(len(ports)) + ' 条中转。')


def old_history(manager, now):
    """Only consider known application files, never live state or manual snapshots."""
    if (manager.root / 'pending.json').exists():
        raise Error('存在未完成事务，暂不清理。')
    cutoff = now - 30 * 86400
    files = []
    backup_dir = manager.root / 'backups'
    automatic = sorted((p for p in backup_dir.glob('*.backup.json')
                        if re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{8}\.(auto|delete)\.backup\.json', p.name)
                        and not p.is_symlink() and p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)
    if not backup_dir.is_symlink():
        files.extend(p for p in automatic[10:] if p.stat().st_mtime < cutoff)
    live = manager.pointers()
    allowed = {'relay.json', '3proxy.cfg', 'access.json', 'private-key.pem', 'certificate.pem', 'exit-location.json'}
    for directory in (manager.root / 'ports').glob('*/revisions'):
        port = directory.parent.name
        if (not re.fullmatch(r'2[0-9]{4}', port) or directory.is_symlink() or directory.parent.is_symlink()
                or directory.parent.parent.is_symlink() or not directory.is_dir()):
            continue
        current = live.get(port, {}).get('revision')
        revisions = [p for p in directory.iterdir() if p.name != current and re.fullmatch('[0-9a-f]{32}', p.name)
                     and not p.is_symlink() and p.is_dir()]
        for p in sorted(revisions, key=lambda p: p.stat().st_mtime, reverse=True)[2:]:
            children = list(p.iterdir())
            if p.stat().st_mtime < cutoff and all(f.name in allowed and f.is_file() and not f.is_symlink()
                                                 and f.stat().st_mtime < cutoff for f in children):
                files.extend(children)
    return files


def maintenance(manager, option):
    with manager.lock(read_only=True):
        if option == '30':
            backups = list((manager.root / 'backups').glob('*.delete.backup.json'))
            if not backups:
                print('没有可用的删除前备份。')
                return
            path = max(backups, key=lambda p: p.stat().st_mtime_ns)
            pointers = manager.pointers()
            missing = [str(r['port']) for r in read_json(path)['relays'] if str(r['port']) not in pointers]
            if not missing:
                print('最近删除前的中转端口均已存在，未覆盖任何节点。')
                return
            print('从最近删除前的备份补回端口 ' + '、'.join(missing) + '。共享组连接可能短暂中断。')
        else:
            files = old_history(manager, time.time())
            if not files:
                print('没有可清理的历史文件。')
                return
            size = sum(p.stat().st_size for p in files)
            print(f'仅清理超过 30 天的自动备份和旧配置，共 {len(files)} 个文件，约 {size / 1048576:.2f} MiB。')
            print('保留手动备份、旧版未分类备份、最近 10 份自动备份、当前配置及每个端口最近两份旧配置。')
    if not confirm('确认补回缺失节点？' if option == '30' else '永久清理以上历史文件？'):
        return
    with manager.lock():
        if option == '30':
            if pointers != manager.pointers() or not path.is_file():
                raise Error('节点或备份已改变，请重新核对。')
            count = manager.restore(path, missing_only=True)
            print(f'已补回 {count} 条中转。')
        else:
            safe = set(old_history(manager, time.time()))
            if not set(files).issubset(safe):
                raise Error('清理范围已变化，请重新核对。')
            for path in files:
                path.unlink()
            for directory in {p.parent for p in files if p.parent.parent.name == 'revisions'}:
                with contextlib.suppress(OSError):
                    directory.rmdir()
            print('历史清理完成。')


def uninstall(manager):
    from shared_access import UNIT
    from domain_web import disable as disable_domain_web
    print('卸载仅删除本项目程序、服务和命令；默认保留 root 可读配置、凭据、备份和日志。')
    if ask('请输入 UNINSTALL 确认卸载') != 'UNINSTALL':
        raise Error('已取消。')
    with manager.lock():
        manager.backup()
        disable_domain_web(manager)
        if Path('/etc/systemd/system', UNIT).exists():
            manager.backend.stop_shared()
            manager.start_shared((None, []))
        for row in manager.rows():
            manager.backend.apply(row['port'], None)
    subprocess.run(['systemctl', 'stop', 'socks-relay-cert.timer'], capture_output=True)
    subprocess.run(['systemctl', 'disable', 'socks-relay-cert.timer'], capture_output=True)
    subprocess.run(['systemctl', 'stop', 'socks-relay-cert.service'], capture_output=True)
    shortcut = Path('/usr/local/bin/sb1')
    if shortcut.is_symlink() and os.readlink(shortcut) == '/usr/local/bin/socks-menu':
        shortcut.unlink()
    for path in (Path('/etc/systemd/system/socks-relay@.service'), Path('/etc/systemd/system/socks-access@.service'),
                 Path('/etc/systemd/system', UNIT),
                 Path('/etc/systemd/system/socks-relay-cert.service'), Path('/etc/systemd/system/socks-relay-cert.timer'), Path('/etc/logrotate.d/socks5-relay-manager'),
                 Path('/usr/local/bin/socks-menu'), Path('/usr/local/bin/socks-relay-uninstall')):
        path.unlink(missing_ok=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    # Fixed, project-specific target, never computed from user input.
    if APP == Path('/opt/socks5-relay-manager'):
        shutil.rmtree(APP)
    print('卸载完成。配置保留在 ' + str(ROOT) + '，日志保留在 ' + str(LOG) + '。')


def menu(manager):
    print('推荐：选 1，选择极简、共享或独立，再粘贴整条 SOCKS5。选 16 查看连接信息，选 18 导出客户端文件。')
    while True:
        try:
            with manager.lock():
                rows = manager.rows()
            enabled = [r for r in rows if r['enabled']]
            lite_count = sum(1 for r in enabled if r.get('lite'))
            running = sum(manager.backend.active(r['port']) for r in enabled if not r.get('lite'))
            if lite_count:
                from shared_access import UNIT
                if manager.backend.call('is-active', '--quiet', UNIT, required=False):
                    running += lite_count
            state = '运行中' if enabled and running == len(enabled) else ('部分运行/异常' if running else '未运行/暂无启用代理')
            print('\n========================================\n        SOCKS5 中转管理系统\n========================================')
            print('系统状态：' + state + '\n代理数量：' + str(len(rows)) + '\n端口范围：20001-29999')
            print('1. 一键添加 AnyTLS + TUIC（粘贴整条 SOCKS5）\n2. 查看全部中转\n3. 删除 SOCKS5 中转\n4. 修改 SOCKS5 中转\n5. 检测所有代理出口 IP\n6. 检测指定代理\n7. 重启代理服务\n8. 查看运行状态\n9. 查看日志\n10. 备份配置\n11. 恢复配置\n12. 更新程序\n13. 卸载程序\n14. 高级：复用现有 TUIC 导出配置\n15. 高级：手动添加本机中转\n16. 查看全部连接信息和账密\n17. 高级：粘贴整条信息添加本机中转\n18. 重新导出双模式客户端文件\n19. 给已有中转启用 AnyTLS + TUIC\n20. 设置 VPS 公网 IP/域名\n21. 高级：添加原生 SOCKS5 中转\n22. 配置域名证书（MiSub / 小火箭 / v2rayN 分发）\n23. 在浏览器打开 TUIC 二维码\n24. 一键诊断连接（已启用入口 / 上游 / 证书）\n25. 切换入口协议（AnyTLS / SS / TUIC / Hysteria 2）\n26. 切换极简 / 共享 / 独立，或还原原模式\n27. 查看网页管理后台地址\n28. 快速开启域名 HTTPS 后台\n29. 设置或关闭域名 HTTPS 后台\n30. 补回最近删除的中转\n31. 预览与清理旧备份和旧配置\n32. 独立 SOCKS5 入口（开启 / 查看 / 改密 / 关闭）\n33. 按节点设置目标 DNS（美洲 / 亚太 / 欧洲 / 就近）\n0. 退出')
            option = ask('请输入选项')
            if option == '0':
                return
            if option == '12':
                from updates import menu as update_menu, UpdateError
                try:
                    if update_menu(manager, APP, ask, confirm):
                        return
                except UpdateError as exc:
                    raise Error(str(exc)) from None
                continue
            if option == '24':
                from diagnostics import run as diagnose
                with manager.lock():
                    candidates = manager.rows()
                    chosen = select_row(manager) if len(candidates) > 1 else (candidates[0] if candidates else None)
                diagnose(manager, [chosen] if chosen else [], Error)
                ask('诊断完成，按回车返回菜单', '')
                continue
            if option == '13':
                uninstall(manager)
                return
            if option in ('23', '27'):
                from domain_web import domain_url
                from web_admin import serve
                with manager.lock():
                    path = show_tuic_qr(manager) if option == '23' else '/'
                    url = domain_url(manager, path)
                if url:
                    print('浏览器地址：' + url)
                else:
                    serve(manager, path)
                continue
            if option in ('28', '29'):
                from domain_web import configure, open_dashboard
                (open_dashboard if option == '28' else configure)(manager)
                continue
            if option == '26':
                configure_topology(manager)
                continue
            if option in ('30', '31'):
                maintenance(manager, option)
                continue
            if option == '3':
                delete_relays(manager)
                continue
            with manager.lock():
                if option == '1':
                    enable_dual(manager)
                elif option in ('4', '15', '21'):
                    previous = select_row(manager) if option == '4' else None
                    note = ask_note() if previous is None else ''
                    row = pasted_row(manager, previous) if previous else new_row(manager, local_tuic=option == '15')
                    if row == previous:
                        print('上游配置未改变，服务保持运行。')
                        continue
                    if row.get('shared'):
                        print('保存后会重启共享入口，组内连接可能短暂断开。')
                    manager.apply({row['port']: row}, notes={row['port']: note} if note else None)
                    if row.get('access'):
                        export_dual(manager)
                    show_connection(manager.row(row['port'], with_note=True), manager)
                elif option == '14':
                    export_tuic(manager)
                elif option == '16':
                    show_all_connections(manager)
                elif option == '17':
                    note = ask_note()
                    row = pasted_row(manager)
                    manager.apply({row['port']: row}, notes={row['port']: note} if note else None)
                    show_connection(row)
                elif option == '18':
                    print('正在检测 SOCKS5 出口 IP 和地区，并重新导出客户端文件…')
                    export_dual(manager, refresh=True)
                elif option == '19':
                    enable_dual(manager, select_row(manager))
                elif option == '20':
                    address = host(ask('VPS 公网 IP/域名'))
                    from access import configs, AccessError
                    try:
                        configs([r for r in manager.rows() if r.get('access')], address)
                    except AccessError as exc:
                        raise Error(str(exc)) from None
                    write_json(manager.root / 'public-address.json', {'address': address})
                    export_dual(manager)
                elif option == '33':
                    configure_dns(manager, select_row(manager))
                elif option == '32':
                    configure_socks5(manager, select_row(manager))
                elif option == '25':
                    from entrance_profiles import configure, PROFILES, profile
                    from access import AccessError
                    row = select_row(manager)
                    if row.get('shared') and row['enabled']:
                        print('更改协议会重启共享入口，组内连接可能短暂断开。')
                    print('1. 仅 TUIC（关闭 TCP 监听）\n2. 仅 Hysteria 2（HTTP/3，需要公共 CA 域名证书）\n3. SS + TUIC（原兼容模式）\n4. AnyTLS + TUIC（替换 SS，需重新导入 TCP 链接）\n0. 返回')
                    choice = ask('选择入口模式')
                    if choice == '0':
                        continue
                    try:
                        changed = configure(manager, row, choice)
                    except AccessError as exc:
                        raise Error(str(exc)) from None
                    if changed['enabled']:
                        export_dual(manager, cached_only=True)
                        saved = manager.row(row['port'], with_note=True)
                        show_connection(saved, manager, manager.exit_locations([saved], cached_only=True))
                    print('当前入口：' + PROFILES[profile(changed['access'])] + '；已停用协议的旧链接不再有效，请重新导入。')
                    print('只调整此节点的协议，不修改 SSH、防火墙、DNS 或其他服务；不能恢复已阻断的 IP，也不能保证不会被识别。')
                elif option == '22':
                    from certificates import configure
                    configure(manager)
                elif option in ('2', '8'):
                    show_rows(manager)
                elif option == '5':
                    for row in manager.rows():
                        test_row(manager, row)
                elif option == '6':
                    test_row(manager, select_row(manager))
                elif option == '7':
                    row = select_row(manager)
                    if row.get('shared') and not confirm('同组入口将一起重启，连接可能短暂断开。继续？'):
                        continue
                    row['enabled'] = True
                    manager.apply({row['port']: row})
                    print(('共享入口重启成功' if row.get('shared') else '指定端口重启成功') + '，所选节点的出口已验证。')
                elif option == '9':
                    from collections import deque
                    row = select_row(manager)
                    if row.get('lite'):
                        print('极简模式没有单节点 3proxy 日志。网页可查看当前连接，菜单 24 可检测入口。')
                        print('共享入口日志（root 可读）：' + str(manager.log / 'access-shared.log'))
                        continue
                    if row.get('shared'):
                        print('共享入口日志（root 可读）：' + str(manager.log / 'access-shared.log'))
                    for path in (manager.log / (kind + '-' + str(row['port']) + '.log') for kind in ('relay', 'service', 'access')):
                        if path.exists():
                            with path.open(encoding='utf-8', errors='replace') as stream:
                                lines = [line.rstrip('\n') for line in deque(stream, maxlen=50)]
                            for line in lines:
                                # Defense in depth for older imported logs.
                                for secret in (row['upstream_password'], row['client_password'], row['upstream_user'],
                                               *([row['access']['tuic_password'], row['access']['ss_password'], row['access'].get('hy2_password', ''), row['access'].get('anytls_password', ''), row['access'].get('socks5', {}).get('password', '')] if row.get('access') else [])):
                                    if secret:
                                        line = line.replace(secret, '********')
                                print(line)
                elif option == '10':
                    print('备份已保存：' + str(manager.backup()))
                elif option == '11':
                    backups = sorted((manager.root / 'backups').glob('*.backup.json'))
                    for i, path in enumerate(backups, 1):
                        print(str(i) + '. ' + path.name)
                    index = number('选择备份编号')
                    if not 1 <= index <= len(backups):
                        raise Error('编号无效。')
                    if confirm('恢复会替换当前中转配置，确认？'):
                        manager.restore(backups[index - 1])
                        print('恢复完成，已验证发生配置变化的启用端口。')
                else:
                    print('无效选项，请输入 0–33。')
        except Error as exc:
            print('错误：' + str(exc))
            if (manager.root / 'pending.json').exists():
                print('未完成事务已保留。请先修复服务故障，再重新执行 sb1；本次不继续自动重试。')
                return
        except (EOFError, KeyboardInterrupt):
            print('\n已退出。未完成事务将在下次管理操作时回滚。')
            return


def main():
    if os.name != 'posix' or os.geteuid() != 0:
        raise Error('管理操作需要 root 权限，请使用 sudo sb1。')
    os.umask(0o077)
    args = sys.argv[1:]
    log_name = None
    if len(args) == 2 and args[0] in ('run', 'access-run') and args[1].isdecimal() and FIRST <= int(args[1]) <= LAST:
        kind = 'service' if args[0] == 'run' else 'access'
        log_name = kind + '-' + str(int(args[1])) + '.log'
    elif args == ['shared-access-run']:
        log_name = 'access-shared.log'
    if log_name:
        fd = os.open(LOG / log_name,
                     os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        os.dup2(fd, 2)
        os.close(fd)
    # systemd's read-only /etc sandbox must never be chmod'ed by the launcher.
    manager = Manager(readonly=bool(log_name))
    if args == ['menu']:
        menu(manager)
    elif args == ['web']:
        from web_admin import serve
        serve(manager)
    elif args == ['web-password']:
        from web_admin import set_password
        set_password(manager)
    elif args == ['web-settings']:
        from domain_web import configure
        configure(manager)
    elif args == ['web-domain-run']:
        from domain_web import run
        run(manager)
    elif args == ['uninstall']:
        uninstall(manager)
    elif len(args) == 2 and args[0] == 'run' and args[1].isdecimal() and FIRST <= int(args[1]) <= LAST:
        manager.run(int(args[1]))
    elif len(args) == 2 and args[0] == 'access-run' and args[1].isdecimal() and FIRST <= int(args[1]) <= LAST:
        manager.run_access(int(args[1]))
    elif args == ['shared-access-run']:
        manager.run_shared()
    elif args == ['check']:
        with manager.lock():
            for row in manager.rows():
                if row['enabled'] and not row.get('lite'):
                    check_config(row, manager.binary)
            manager.prepare_shared(manager.pointers())
    elif args == ['restart-installed']:
        with manager.lock():
            manager.restart_installed()
    elif args == ['status']:
        with manager.lock():
            show_rows(manager)
    elif args == ['renew-cert']:
        from certificates import renew
        with manager.lock():
            renew(manager)
    else:
        raise Error('用法：sb1（兼容 socks-menu），或 manager.py status/check。')


if __name__ == '__main__':
    sys.modules['manager'] = sys.modules[__name__]
    try:
        main()
    except Error as error:
        print('错误：' + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Never expose exception values that may contain a credential.
        print('错误：操作未完成。请查看服务状态；配置事务会在下次操作时尝试回滚。', file=sys.stderr)
        sys.exit(1)
