"""Actual installer, systemd startup, repeat install, rollback and persistence."""
import copy
import contextlib
import fcntl
import http.client
import io
import os
from pathlib import Path
import pty
import select
import socket
import struct
import subprocess
import sys
import termios
import time
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).parent))
from test_relay import m, serve, Target, Upstream, PASSWORD
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import access


def run_from_tty(steps=None):
    master, terminal = pty.openpty()
    try:
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack('HHHH', 9, 42, 0, 0))
        process = subprocess.Popen(['sb1'], stdin=terminal, stdout=terminal, stderr=terminal,
                                   env={**os.environ, 'TERM': 'xterm', 'PYTHONIOENCODING': 'utf-8'})
    except Exception:
        os.close(master)
        raise
    finally:
        os.close(terminal)
    try:
        pending = b''
        for keys, message in steps or [
            (b'', '请输入选项'),
            (b'3\n', '已选 0 条'),
            (b' ', '已选 1 条'),
            (b'\x1b[B\x1b[B', '3/3'),
            (b' ', '已选 2 条'),
            (b'\r', '核对 2 条待删除中转'),
            (b'\r', '已选 2 条'),  # Enter on the default action goes back.
            (b'\r', '核对 2 条待删除中转'),
            (b'\x1b', '已选 2 条'),
            (b'\r', '核对 2 条待删除中转'),
            (b'\x1b[C', '> 确认删除'),
            (b'\r', '已删除 2 条中转'),
            (b'', '请输入选项'),
        ]:
            if keys:
                os.write(master, keys)
            marker = message.encode()
            deadline = time.monotonic() + 10
            while marker not in pending:
                ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
                if not ready:
                    raise AssertionError(f'Terminal did not show {message!r}: {pending[-1400:]!r}')
                pending += os.read(master, 65536)
            pending = pending.split(marker, 1)[1]
        os.write(master, b'0\n')
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)

if os.geteuid() != 0 or os.environ.get('RELAY_DISPOSABLE_HOST') != 'YES':
    raise SystemExit('只允许在明确标记的可丢弃 root 测试主机运行。')
os.umask(0o077)
target, upstream, second = serve(Target), serve(Upstream), serve(Upstream)
target.hits = []
upstream.user, upstream.password = 'systemd-test', PASSWORD
upstream.requests, upstream.exit_source = [], '127.0.0.2'
second.user, second.password = 'systemd-other', PASSWORD
second.requests, second.exit_source = [], '127.0.0.3'
manager = m.Manager(ip_url='http://exit.invalid:' + str(target.server_address[1]))
rows = []
try:
    with manager.lock():
        try:
            with manager.lock(wait=False, read_only=True):
                raise AssertionError('web read should not acquire a lock during a configuration change')
        except m.OperationBusy:
            pass
    shortcut = Path('/usr/local/bin/sb1')
    assert shortcut.is_symlink() and os.readlink(shortcut) == '/usr/local/bin/socks-menu'
    menu = subprocess.run(['sb1'], input='0\n', text=True, capture_output=True, check=True)
    assert '查看全部连接信息和账密' in menu.stdout
    print('PASS: sb1 opens the actual Chinese management menu', flush=True)
    from web_admin import PASSWORD_FILE, PORT, password_digest
    settings = manager.root / PASSWORD_FILE
    salt = b'disposable-fixture'
    m.write_json(settings, {'salt': salt.hex(), 'digest': password_digest('install-fixture-password', salt).hex()})
    web = subprocess.Popen(['sb1', 'web'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while not m.listening(PORT, '127.0.0.1'):
            assert web.poll() is None and time.monotonic() < deadline, 'installed web listener did not start'
            time.sleep(.05)
        for path, status in (('/', 303), ('/style.css', 200), ('/app.js', 200), ('/icon.png', 200)):
            connection = http.client.HTTPConnection('127.0.0.1', PORT, timeout=5)
            try:
                connection.request('GET', path)
                response = connection.getresponse()
                assert response.status == status, path
                response.read()
            finally:
                connection.close()
    finally:
        m.stop_process(web)
        settings.unlink()
    assert not m.listening(PORT, '127.0.0.1')
    print('PASS: installed sb1 web starts on demand, ships UI assets and stops without a service', flush=True)
    import certificates
    import domain_web
    from test_certificates import CertificateTests
    from test_domain_web import LocalHTTPS
    CertificateTests.setUpClass()
    fixture = CertificateTests()
    cert_settings = dict(domain=fixture.domain, email='', webroot='', challenge=certificates.DNS01)
    settings_file = manager.root / certificates.SETTING
    cert, key = certificates.material_paths(m.APP, fixture.domain)
    public_port = m.free_port()
    try:
        m.atomic(cert, fixture.cert)
        m.atomic(key, fixture.key)
        m.write_json(settings_file, cert_settings)
        m.write_json(settings, {'salt': salt.hex(), 'digest': password_digest('install-fixture-password', salt).hex()})
        address = f'https://{fixture.domain}:{public_port}/'
        setup = subprocess.run(['sb1'], input=f'28\n1\n{public_port}\n0\n', check=True,
                               text=True, capture_output=True, env={**os.environ, 'SSL_CERT_FILE': str(cert)})
        assert 'HTTPS TCP 端口' in setup.stdout and address in setup.stdout
        assert manager.backend.call('is-active', '--quiet', domain_web.SOCKET, required=False)
        assert manager.backend.call('is-enabled', '--quiet', domain_web.SOCKET, required=False)
        manager.backend.call('stop', domain_web.SOCKET, domain_web.SERVICE)
        original_setting = (manager.root / domain_web.SETTING).read_bytes()
        opened = subprocess.run(['sb1'], input='28\n0\n', check=True, text=True, capture_output=True)
        assert address in opened.stdout and 'HTTPS TCP 端口' not in opened.stdout
        assert (manager.root / domain_web.SETTING).read_bytes() == original_setting
        assert manager.backend.call('is-active', '--quiet', domain_web.SOCKET, required=False)
        assert not manager.backend.call('is-active', '--quiet', domain_web.SERVICE, required=False)
        current_version = m.APP / 'current' / 'VERSION'
        m.atomic(current_version, '1.6.6\n')
        conn = LocalHTTPS(fixture.domain, public_port, context=fixture.context(), timeout=8)
        try:
            conn.request('GET', '/')
            response = conn.getresponse()
            assert response.status == 303 and response.getheader('Location') == '/login?next=/'
            response.read()
            conn.request('GET', '/login')
            response = conn.getresponse()
            assert response.status == 200 and b'data-version="1.6.6"' in response.read()
        finally:
            conn.close()
        assert manager.backend.call('is-active', '--quiet', domain_web.SERVICE, required=False)
        show_pid = ['systemctl', 'show', domain_web.SERVICE, '--property=MainPID']
        pid = subprocess.check_output(show_pid)
        opened = subprocess.run(['sb1'], input='28\n0\n', check=True, text=True, capture_output=True)
        assert address in opened.stdout and subprocess.check_output(show_pid) == pid
        settings_menu = subprocess.run(['sb1', 'web-settings'], input='0\n', check=True, text=True, capture_output=True)
        assert address in settings_menu.stdout and '关闭域名访问' in settings_menu.stdout
        subprocess.run(['bash', 'install.sh', '--local'], check=True)
        assert manager.backend.call('is-active', '--quiet', domain_web.SOCKET, required=False)
        assert not manager.backend.call('is-active', '--quiet', domain_web.SERVICE, required=False)
        assert (manager.root / domain_web.SETTING).read_bytes() == original_setting
        expected_version = Path('VERSION').read_text().strip()
        assert current_version.read_text().strip() == expected_version
        conn = LocalHTTPS(fixture.domain, public_port, context=fixture.context(), timeout=8)
        web_dir = m.APP / 'current' / 'web'
        offline = web_dir.with_name('web.offline-test')
        web_dir.rename(offline)
        try:
            conn.request('GET', '/login')
            response = conn.getresponse()
            html = response.read()
            assert response.status == 200 and f'data-version="{expected_version}"'.encode() in html
            assert b'<style>' in html and b'data:image/png;base64,' in html
            conn.request('GET', '/app.js')
            response = conn.getresponse()
            assert response.status == 200 and b'applyFilters' in response.read()
        finally:
            offline.rename(web_dir)
            conn.close()
        assert subprocess.check_output(show_pid) != pid
        print('PASS: upgraded HTTPS keeps its socket and serves the new release on the next request', flush=True)
    finally:
        with manager.lock():
            domain_web.disable(manager)
        for path in (settings, settings_file, cert, key):
            path.unlink(missing_ok=True)
        CertificateTests.tearDownClass()
    assert not m.listening(public_port, '127.0.0.1')
    print('PASS: sb1 configures HTTPS once, wakes the saved socket, and preserves active sessions', flush=True)
    with manager.lock():
        for i in range(3):
            row = dict(port=manager.allocate(), upstream_host='127.0.0.1', upstream_port=upstream.server_address[1],
                       upstream_user=upstream.user, upstream_password=PASSWORD, client_user='systemd' + str(i),
                       client_password=PASSWORD, sources=['127.0.0.1'], bind='0.0.0.0', enabled=True)
            if i == 1:
                row['bind'] = '127.0.0.1'
                row['access'] = access.generate(rows, row['port'])
            manager.apply({row['port']: row})
            rows.append(row)
    print('PASS: real systemd startup and relay exit verification', flush=True)
    from web_activity import last_forwarded, snapshot as activity_snapshot
    port = rows[1]['port']
    path = manager.log / f'relay-{port}.log'
    # 3proxy flushes log records on its scheduled loop.
    deadline = time.monotonic() + 5
    while last_forwarded(path, port, 32768) is None and time.monotonic() < deadline:
        time.sleep(0.1)
    with socket.create_connection(('127.0.0.1', port), timeout=3):
        observed = activity_snapshot(rows, manager.log)
        assert observed[port]['connections'] >= 1
        assert observed[port]['recent']
    print('PASS: usage snapshot finds a real relay connection and existing forwarded traffic', flush=True)
    for row in rows:
        subprocess.run(['systemctl', 'is-enabled', '--quiet', manager.backend.unit(row['port'])], check=True)
        assert manager.verify(row)[0] == '127.0.0.2'
    dual = rows[1]
    dual_unit = 'socks-access@' + str(dual['port']) + '.service'
    subprocess.run(['systemctl', 'is-enabled', '--quiet', dual_unit], check=True)
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    print('PASS: actual encrypted TCP + TUIC service, boot enablement, TCP/UDP listener ownership', flush=True)
    original = manager.pointers()
    subprocess.run(['bash', 'install.sh', '--local'], check=True)
    assert shortcut.is_symlink() and os.readlink(shortcut) == '/usr/local/bin/socks-menu'
    assert manager.pointers() == original
    for row in rows:
        assert manager.verify(row)[0] == '127.0.0.2'
    print('PASS: repeated installation preserves credentials and active revisions', flush=True)
    survivor_unit = manager.backend.unit(rows[1]['port'])
    survivor_pid = subprocess.check_output(['systemctl', 'show', survivor_unit, '--property=MainPID'])
    front_pid = subprocess.check_output(['systemctl', 'show', dual_unit, '--property=MainPID'])
    target_ports = (rows[0]['port'], rows[2]['port'])
    run_from_tty()
    assert all(str(port) not in manager.pointers() and not manager.backend.active(port) for port in target_ports)
    assert subprocess.check_output(['systemctl', 'show', survivor_unit, '--property=MainPID']) == survivor_pid
    assert subprocess.check_output(['systemctl', 'show', dual_unit, '--property=MainPID']) == front_pid
    print('PASS: menu batch deletion stops only selected independent nodes', flush=True)
    with manager.lock():
        bad = copy.deepcopy(rows[1])
        bad['upstream_password'] = 'incorrect'
        try:
            manager.apply({bad['port']: bad})
            raise AssertionError('bad upstream unexpectedly accepted')
        except m.Error:
            pass
    assert manager.verify(rows[1])[0] == '127.0.0.2'
    print('PASS: actual systemd transaction rollback', flush=True)
    subprocess.run(['systemctl', 'kill', '--signal=SIGKILL', survivor_unit], check=True)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            assert manager.verify(rows[1])[0] == '127.0.0.2'
            break
        except (m.Error, AssertionError):
            time.sleep(0.5)
    else:
        raise AssertionError('systemd did not restart crashed process')
    print('PASS: systemd automatic crash restart', flush=True)
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    subprocess.run(['systemctl', 'kill', '--signal=SIGKILL', dual_unit], check=True)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True):
            break
        time.sleep(.5)
    else:
        raise AssertionError('dual service did not restart')
    print('PASS: dual service survives inner core restart and recovers from its own crash', flush=True)
    from entrance_profiles import configure
    from diagnostics import local_entrance
    with manager.lock():
        reduced = configure(manager, manager.row(dual['port']), '1')
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, udp_only=True)
    assert not manager.backend.owns_listener(dual['access']['port'], unit=dual_unit)
    assert local_entrance(manager, reduced, 'tuic')[0] == '127.0.0.2'
    with manager.lock():
        changed = configure(manager, reduced, '4')
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    assert local_entrance(manager, changed, 'tcp')[0] == '127.0.0.2'
    assert local_entrance(manager, changed, 'tuic')[0] == '127.0.0.2'
    import socks_entry

    def extra_access(port, action, source='127.0.0.1'):
        with manager.lock():
            current = manager.row(port)
            updated = socks_entry.change(manager, current, action, source)
            manager.apply({port: updated}, verify=False, access_only=True)
            return updated

    def check_extra(row, expected):
        entry = row['access']['socks5']
        assert m.health('127.0.0.1', entry['port'], socks_entry.username(row), entry['password'], manager.ip_url)[0] == expected

    enabled_extra = extra_access(dual['port'], 'enable')
    check_extra(enabled_extra, '127.0.0.2')
    extra_access(dual['port'], 'off')
    assert not m.listening(enabled_extra['access']['socks5']['port'], '127.0.0.1')
    with manager.lock():
        configure(manager, changed, '3')
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    print('PASS: actual systemd UDP-only transition, AnyTLS + TUIC queries and SS listener restoration', flush=True)
    for row in manager.rows():
        manager.backend.apply(row['port'], None)
    # New management process and state load, then systemd restart. This is not a VPS reboot.
    manager = m.Manager(ip_url=manager.ip_url)
    for row in manager.rows():
        manager.backend.apply(row['port'], row)
        assert manager.verify(row)[0] == '127.0.0.2'
    for path in manager.root.rglob('*'):
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600), path
    for path in manager.log.glob('*.log'):
        assert path.stat().st_mode & 0o777 == 0o600, path
        assert PASSWORD not in path.read_text(errors='replace'), path
    print('PASS: process restart persistence, boot enablement, credentials/log permissions', flush=True)
    old_release = os.readlink('/opt/socks5-relay-manager/current')
    original_pointers = manager.pointers()
    source_unit = Path('systemd/socks-relay@.service')
    source_text = source_unit.read_text()
    try:
        source_unit.write_text(source_text.replace('ExecStart=/usr/bin/python3', 'ExecStart=/nonexistent-test-python'))
        result = subprocess.run(['bash', 'install.sh', '--local'])
        assert result.returncode != 0, 'broken update should fail'
    finally:
        source_unit.write_text(source_text)
    assert os.readlink('/opt/socks5-relay-manager/current') == old_release
    assert manager.pointers() == original_pointers
    for row in manager.rows():
        assert manager.verify(row)[0] == '127.0.0.2'
    print('PASS: installer/update failure restores old release, unit, binary and running relays', flush=True)

    from shared_access import UNIT
    other_port = manager.allocate()
    line = 'socks5://' + quote(second.user, safe='') + ':' + quote(second.password, safe='') + '@127.0.0.1:' + str(second.server_address[1])
    display = io.StringIO()
    independent_pid = subprocess.check_output(['systemctl', 'show', dual_unit, '--property=MainPID'])
    with patch.object(m, 'public_address', return_value='203.0.113.1'), contextlib.redirect_stdout(display):
        with patch('builtins.input', side_effect=['1', '0', '0']), patch.object(m.getpass, 'getpass') as paste:
            m.menu(manager)
            paste.assert_not_called()
        assert str(other_port) not in manager.pointers()
        with patch('builtins.input', side_effect=['1', 'invalid', '', '共享测试', '19', str(dual['port']), '0']), \
             patch.object(m.getpass, 'getpass', return_value=line) as paste:
            m.menu(manager)
            paste.assert_called_once()
    other = manager.row(other_port)
    assert other['access']['profile'] == 'anytls'
    assert other['shared'] is True and other.get('lite') is True
    assert manager.row(other_port, with_note=True)['note'] == '共享测试'
    assert '请输入 1、2、3 或 0' in display.getvalue() and '运行方式：极简' in display.getvalue()
    assert '此节点已启用加密入口' in display.getvalue()
    assert subprocess.check_output(['systemctl', 'show', dual_unit, '--property=MainPID']) == independent_pid
    assert manager.backend.owns_listener(other['access']['port'], unit=UNIT, both=True)
    print('PASS: menu 1 cancels before requesting credentials, retries invalid mode, and defaults to lite; menu 19 preserves an active core', flush=True)
    ports = (dual['port'], other['port'])
    saved_links = access.configs([manager.row(port) for port in ports], '203.0.113.1')
    selection = ','.join(map(str, ports))
    switched = subprocess.run(['sb1'], input='26\n' + selection + '\n1\n8\n0\n',
                              text=True, capture_output=True, check=True)
    assert '已切换 2 个入口' in switched.stdout and switched.stdout.count('共享入口 运行中') == 2
    assert subprocess.run(['systemctl', 'is-enabled', '--quiet', UNIT]).returncode == 0
    for port in ports:
        assert not manager.backend.call('is-active', '--quiet', f'socks-access@{port}.service', required=False)

    def check_shared():
        for port, exit_ip in zip(ports, ('127.0.0.2', '127.0.0.3')):
            row = manager.row(port)
            assert manager.backend.owns_listener(row['access']['port'], unit=UNIT, both=True)
            for protocol in ('tcp', 'tuic'):
                assert local_entrance(manager, row, protocol)[0] == exit_ip

    check_shared()
    assert access.configs([manager.row(port) for port in ports], '203.0.113.1') == saved_links
    print('PASS: menu switches two endpoints to one sing-box with distinct authenticated upstreams and identical exports', flush=True)
    subprocess.run(['bash', 'install.sh', '--local'], check=True)
    check_shared()
    print('PASS: repeated installation preserves shared listeners and both working exits', flush=True)

    from shared_access import switch
    import statistics

    def sample_group(members=ports):
        # Sum proportional resident memory of the forwarding processes only,
        # with the same ports, credentials and local HTTP target in both modes.
        times = []
        for _ in range(4):
            for p, expected in zip(ports, ('127.0.0.2', '127.0.0.3')):
                ip, elapsed = manager.verify(manager.row(p))
                assert ip == expected
                times.append(elapsed)
        pss = 0
        processes = 0
        for name in [UNIT] + [manager.backend.unit(p) for p in members]:
            prop = subprocess.check_output(['systemctl', 'show', name, '-p', 'MainPID'], text=True)
            pid = int(prop.partition('=')[2])
            if not pid:
                continue
            processes += 1
            directory = Path('/proc') / str(pid)
            path = directory / 'smaps_rollup'
            if not path.exists():
                path = directory / 'smaps'
            with path.open() as stream:
                pss += sum(int(line.split()[1]) for line in stream if line.startswith('Pss:'))
        return processes, pss, statistics.median(times)

    standalone = extra_access(other_port, 'enable')
    check_extra(standalone, '127.0.0.3')
    blocked = extra_access(dual['port'], 'enable', '192.0.2.1')
    try:
        check_extra(blocked, '127.0.0.2')
    except m.Error:
        pass
    else:
        raise AssertionError('unauthorized source accepted')
    check_shared()
    extra_access(dual['port'], 'off')
    baseline = sample_group()
    with patch('builtins.input', side_effect=['all', '3']):
        m.configure_topology(manager)
    check_shared()
    check_extra(manager.row(other_port), '127.0.0.3')
    extra_access(other_port, 'off')
    assert not m.listening(standalone['access']['socks5']['port'], '127.0.0.1')
    print('PASS: authenticated extra SOCKS5 in independent, shared and lite modes, source isolation and closure', flush=True)
    # A failing upstream must never leak into another route or direct fallback.
    with patch.object(second, 'user', 'temporarily-unavailable'):
        try:
            manager.verify(manager.row(other_port))
        except m.Error:
            pass
        else:
            raise AssertionError('failed SOCKS authentication must fail closed')
        assert manager.verify(manager.row(dual['port']))[0] == '127.0.0.2'
    lite_usage = sample_group()
    print(f'LITE METRICS (processes, PSS KiB, median local query ms): shared={baseline}, lite={lite_usage}', flush=True)
    assert baseline[0] == 3 and lite_usage[0] == 1
    assert access.configs(manager.rows(), '203.0.113.1') == saved_links
    for port in ports:
        assert manager.row(port)['lite']
        assert not manager.backend.active(port)
        assert not manager.backend.call('is-enabled', '--quiet', manager.backend.unit(port), required=False)
        assert manager.backend.owns_listener(port, unit=UNIT)
        assert not (manager.revision(port, manager.current_pointer(port)) / '3proxy.cfg').exists()
    assert manager.row(other_port, with_note=True)['note'] == '共享测试'
    with manager.lock():
        manager.restart_installed()
        original = manager.pointers()
        try:
            with patch.object(manager, 'verify', side_effect=m.Error('synthetic post-switch failure')):
                manager.apply({other_port: switch(manager.row(other_port), 'shared')})
        except m.Error as exc:
            assert '已自动回滚' in str(exc)
        else:
            raise AssertionError('failed switch did not rollback')
        assert manager.pointers() == original
    check_shared()
    with manager.lock():
        manager.apply({other_port: dict(manager.row(other_port), enabled=False)})
        assert not m.listening(other_port)
        assert not manager.backend.active(other_port)
        manager.apply({other_port: dict(manager.row(other_port), enabled=True)})
        manager.apply({other_port: switch(manager.row(other_port), 'revert')})
    assert manager.backend.active(other_port) and not manager.backend.active(dual['port'])
    check_shared()
    run_from_tty([(b'', '请输入选项'), (b'26\n', '已选 0 条'), (b'A', '已选 2 条'),
                  (b'\r', '选择运行方式'), (b'4\n', '已切换 1 个入口'), (b'', '请输入选项')])
    assert all(manager.backend.active(port) for port in ports)
    assert access.configs(manager.rows(), '203.0.113.1') == saved_links
    check_shared()
    print('PASS: lite SS/TUIC fixed routes, process count, mixed mode, pause, rollback and revert', flush=True)
    # Reproduce the original ten-node layout with eight additional light users.
    # Keep the same two active routes, and compare identical request sequences.
    with manager.lock():
        extra = {}
        base = manager.row(dual['port'])
        for number in range(20051, 20059):
            extra[number] = dict(base, port=number, access=dict(base['access'], port=number + 10000))
        members = [*ports, *extra]
        manager.apply(extra)
        check_shared()
        shared_ten = sample_group(members)
        manager.apply({p: switch(manager.row(p), 'lite') for p in members})
        check_shared()
        lite_ten = sample_group(members)
        print(f'LITE METRICS 10 nodes (processes, PSS KiB, median local query ms): shared={shared_ten}, lite={lite_ten}', flush=True)
        assert (shared_ten[0], lite_ten[0]) == (11, 1)
        changes = {p: switch(manager.row(p), 'revert') for p in ports}
        changes.update(dict.fromkeys(extra))
        manager.apply(changes)
    check_shared()
    group_pid = subprocess.check_output(['systemctl', 'show', UNIT, '--property=MainPID'])
    with manager.lock():
        bad = dict(manager.row(other['port']), upstream_password='incorrect')
        try:
            manager.apply({bad['port']: bad})
        except m.Error as exc:
            assert '已自动回滚' in str(exc)
        else:
            raise AssertionError('bad shared upstream unexpectedly accepted')
    check_shared()
    assert subprocess.check_output(['systemctl', 'show', UNIT, '--property=MainPID']) == group_pid
    print('PASS: a failed shared edit keeps the existing shared process running', flush=True)
    with manager.lock():
        manager.apply({other_port: dict(manager.row(other_port), enabled=False)})
        assert not manager.backend.active(other_port)
        assert manager.backend.owns_listener(dual['access']['port'], unit=UNIT, both=True)
        manager.apply({other_port: dict(manager.row(other_port), enabled=True)})
        assert manager.row(other_port, with_note=True)['note'] == '共享测试'
    check_shared()
    print('PASS: pause and resume preserve both routes and the note', flush=True)
    switched = subprocess.run(['sb1'], input=f'26\n{dual["port"]}\n2\n0\n',
                              text=True, capture_output=True, check=True)
    assert '已切换 1 个入口' in switched.stdout
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    assert manager.backend.owns_listener(other['access']['port'], unit=UNIT, both=True)
    assert local_entrance(manager, manager.row(dual['port']), 'tuic')[0] == '127.0.0.2'
    assert local_entrance(manager, manager.row(other['port']), 'tcp')[0] == '127.0.0.3'
    with manager.lock():
        for _ in range(6):
            manager.backend.apply(dual['port'], manager.row(dual['port']))
            manager.backend.stop_shared()
            manager.backend.start_shared([(other['access']['port'], False)])
    assert local_entrance(manager, manager.row(dual['port']), 'tcp')[0] == '127.0.0.2'
    assert local_entrance(manager, manager.row(other['port']), 'tuic')[0] == '127.0.0.3'
    print('PASS: consecutive validated relay and entrance starts do not trip the systemd crash-loop limit', flush=True)
    with manager.lock():
        manager.apply({other['port']: None})
    assert not manager.backend.call('is-active', '--quiet', UNIT, required=False)
    assert not manager.backend.call('is-enabled', '--quiet', UNIT, required=False)
    assert not (manager.root / 'shared-access.json').exists()
    assert manager.backend.owns_listener(dual['access']['port'], unit=dual_unit, both=True)
    print('PASS: shared and independent modes coexist; deleting the last shared endpoint stops the shared service', flush=True)
finally:
    with manager.lock():
        manager.apply({r['port']: None for r in manager.rows()})
    for server in (target, upstream, second):
        server.shutdown()
        server.server_close()
