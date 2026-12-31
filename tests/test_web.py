"""Loopback HTTP, session boundaries, persisted admin password and relay forms."""
import base64
import gzip
import hashlib
import re
import contextlib
import copy
import http.client
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import manager
import test_certificates
import web_admin
import web_activity
import web_views

PASSWORD = 'local-fixture-password-42'
UPSTREAM = 'new-proxy.example:1080:fixture-account:fixture-proxy-secret'


class Fixture:
    def __init__(self, root, row):
        self.root = root
        self.log = root / 'logs'
        self.log.mkdir()
        self.access_binary = root / 'sing-box'
        self.access_binary.touch()
        row = dict(row, upstream_host='initial-proxy.example', upstream_port=1080,
                   upstream_user='initial-account', upstream_password='initial-fixture-secret',
                   bind='127.0.0.1', sources=['127.0.0.1'])
        self.data = {row['port']: row}
        self.notes = {}
        self.writes = self.probes = 0
        self.outcomes = {row['port']: {'ip': '8.8.8.8', 'country': '美国', 'checked': 1}}
        self.failed_ports = set()
        self.busy = False
        manager.write_json(root / 'public-address.json', {'address': '203.0.113.1'})
        self.write_password(PASSWORD)

    def write_password(self, password):
        salt = b'test-only-salt!!'
        manager.write_json(self.root / web_admin.PASSWORD_FILE,
                           {'salt': salt.hex(), 'digest': web_admin.password_digest(password, salt).hex()})

    @contextlib.contextmanager
    def lock(self, wait=True, read_only=False):
        if self.busy:
            assert wait is False
            raise manager.OperationBusy('正在更新中转，请稍后重试。')
        yield

    def rows(self, with_note=False, web=False):
        return [self.row(port, with_note, web=web) for port in self.data]

    def row(self, port, with_note=False, pointer=None, web=False):
        row = copy.deepcopy(self.data[port])
        if web:
            row['_pointer'] = self.pointers()[str(port)]
        if with_note and self.notes.get(port):
            row['note'] = self.notes[port]
        return row

    def set_note(self, port, note, *, private=False):
        self.notes[port] = note.strip()
        return self.row(port, with_note=True)

    def current_pointer(self, port):
        return self.pointers().get(str(port))

    def pointers(self):
        return {str(port): {'note': self.notes.get(port, '')} for port in self.data}

    def allocate(self):
        return next(port for port in range(20001, 20010) if port not in self.data)

    def apply(self, changes, *, notes=None, verify=True, access_only=False):
        for port, row in changes.items():
            if row is None:
                del self.data[port]
                self.notes.pop(port, None)
            else:
                self.data[port] = manager.validate(copy.deepcopy(row))
        self.notes.update(notes or {})
        self.writes += 1

    def exit_location(self, row, refresh=False, cached_only=False, cooldown=0, pointer=None):
        assert refresh or cached_only
        port = row['port']
        if refresh:
            assert cooldown == web_admin.EXIT_COOLDOWN
            self.probes += 1
            self.outcomes[port] = ({'ip': '', 'country': '', 'checked': 1} if port in self.failed_ports
                                   else {'ip': '9.9.9.9', 'country': '美国', 'checked': 1})
        return self.outcomes.get(port, {'ip': '', 'country': '', 'checked': 0})


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_certificates.CertificateTests.setUpClass()
        cls.fixture = test_certificates.CertificateTests()

    @classmethod
    def tearDownClass(cls):
        test_certificates.CertificateTests.tearDownClass()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        row = self.fixture.row()
        row['access'].update(server_name='tuic.example.test', certificate_trust='system')
        self.instance = Fixture(Path(folder.name), row)
        self.server = web_admin.AdminServer(self.instance, port=0)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.origin = f'http://127.0.0.1:{self.port}'
        self.cookie = ''

    def call(self, path, form=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=6)
        request_headers = {'Cookie': self.cookie} if self.cookie else {}
        if form is not None:
            request_headers.update({'Origin': self.origin, 'Content-Type': 'application/x-www-form-urlencoded'})
        request_headers.update(headers or {})
        try:
            connection.request('GET' if form is None else 'POST', path,
                               urlencode(form) if form is not None else None, request_headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def login(self):
        status, headers, _ = self.call('/login', {'password': PASSWORD, 'next': '/nodes/20001/qr'})
        self.assertEqual(status, 303)
        self.assertEqual(headers['Location'], '/nodes/20001/qr')
        self.assertIn('HttpOnly; SameSite=Strict', headers['Set-Cookie'])
        self.cookie = headers['Set-Cookie'].split(';', 1)[0]

    def test_guard_download_needs_current_auth_and_revision(self):
        url = '/nodes/20001/rtc'
        self.assertEqual(self.call(url, {'client': 'clash'})[0], 303)
        self.login()
        self.assertEqual(self.call(url)[0], 404)
        self.assertIn(b'href="/nodes/20001#rtc"', self.call('/')[2])
        self.assertIn(b'action="/nodes/20001/rtc"', self.call('/nodes/20001')[2])
        values = dict(csrf=self.server.csrf, client='clash',
                      version=web_views.node_version(self.instance.current_pointer(20001)))
        self.assertEqual(self.call(url, dict(values, csrf='bad'))[0], 403)
        self.assertEqual(self.call(url, dict(values, version='old'))[0], 409)
        self.assertEqual(self.call(url, dict(values, client='../../private'))[0], 400)
        self.assertEqual(self.call(url, dict(values, client='hysteria2'))[0], 400)
        self.instance.data[20002] = dict(self.instance.row(20001), port=20002, access=None)
        self.assertEqual(self.call('/nodes/20002/rtc', values)[0], 400)
        for client in ('clash', 'tcp', 'tuic', 'shadowrocket'):
            status, headers, body = self.call(url, dict(values, client=client))
            self.assertEqual((status, headers['Cache-Control']), (200, 'no-store'))
            self.assertEqual(headers['Content-Type'], 'application/octet-stream')
            self.assertIn('attachment; filename=', headers['Content-Disposition'])
            for secret in (b'initial-fixture-secret', b'local-only', b'PRIVATE KEY', b'initial-proxy.example',
                           self.server.csrf.encode(), b'20002'):
                self.assertNotIn(secret, body)
        self.instance.data[20001]['enabled'] = False
        self.assertEqual(self.call(url, values)[0], 400)
        self.assertNotIn(b'/rtc"', self.call('/nodes/20001')[2])
        self.assertEqual((self.instance.writes, self.instance.probes), (0, 0))

    def test_rtc_profiles_only_include_active_entrances_and_no_direct_fallback(self):
        import rtc_profiles as rtc
        from entrance_profiles import set_profile, modes, PROFILES
        original = self.instance.row(20001)
        for profile in PROFILES:
            row = dict(original, access=set_profile(original['access'], profile), private_note=True, note='keep-private')
            before = copy.deepcopy(row)
            choices = rtc.choices(row['access'])
            self.assertEqual(set(choices), {'clash', 'shadowrocket', *modes(row['access'])})
            for client in choices:
                filename, body = rtc.download(row, '203.0.113.1', {}, client)
                self.assertNotIn('keep-private', body)
                self.assertNotIn('DIRECT', body)
                if client == 'shadowrocket':
                    self.assertNotIn('203.0.113.1', body)
                    self.assertIn('NOT,((PROTOCOL,UDP)),PROXY\nFINAL,REJECT', body)
                    continue
                data = json.loads(body)
                if client == 'clash':
                    self.assertNotIn('listeners', data)
                    self.assertTrue(data['tun']['strict-route'] and data['tun']['enable'])
                    self.assertEqual(data['rules'], ['NETWORK,UDP,REJECT', 'MATCH,中转出口'])
                    self.assertEqual(len(data['proxies']), len(modes(row['access'])))
                    self.assertEqual(data['proxy-groups'][-1]['name'], '中转出口')
                else:
                    self.assertEqual([i['type'] for i in data['inbounds']], ['tun'])
                    self.assertTrue(data['inbounds'][0]['strict_route'])
                    outbound, = data['outbounds']
                    self.assertNotEqual(outbound['type'], 'direct')
                    self.assertEqual(data['route']['final'], outbound['tag'])
                    self.assertEqual(data['route']['rules'][-1], {'network': 'udp', 'action': 'reject'})
                    self.assertEqual(outbound['server_port'], row['access']['port'])
                    self.assertFalse(outbound.get('tls', {}).get('insecure', False))
                if profile != 'compat':
                    self.assertNotIn(row['access']['ss_password'], body)
            self.assertEqual(row, before)
        row = self.fixture.row()
        for client, secret in [('clash', row['access']['fingerprint']), ('tuic', 'BEGIN CERTIFICATE')]:
            self.assertIn(secret, rtc.download(row, '203.0.113.1', {}, client)[1])

    def test_qr_link_and_password_rotation_keep_credentials_private(self):
        status, headers, body = self.call('/nodes/20001/qr')
        self.assertEqual((status, headers['Location']), (303, '/login?next=/nodes/20001/qr'))
        self.assertNotIn(b'tuic://', body)
        self.assertEqual(self.call('/nodes/20001/qr.png')[0], 303)
        self.assertEqual(self.server.server_address[0], '127.0.0.1')
        self.login()
        page = self.call('/nodes/20001/qr')[2].decode()
        self.assertIn('美国-8.8.8.8-20001-TUIC', page)
        status, headers, body = self.call('/nodes/20001/qr.png')
        self.assertEqual((status, headers['Content-Type'], headers['Cache-Control']), (200, 'image/png', 'no-store'))
        self.assertTrue(body.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertIn('tuic://', self.call('/nodes/20001')[2].decode())
        self.assertEqual(self.instance.probes, 0)
        self.instance.write_password('another-fixture-password')
        self.assertEqual(self.call('/nodes/20001/qr.png')[0], 303)

    def test_login_throttled_and_request_source_verified(self):
        self.assertEqual(self.call('/', headers={'Host': 'foreign.example'})[0], 403)
        for i in range(web_admin.ATTEMPTS):
            status, _, _ = self.call('/login', {'password': 'wrong-password'})
            self.assertEqual(status, 429 if i + 1 == web_admin.ATTEMPTS else 401)
        status, headers, _ = self.call('/login', {'password': PASSWORD})
        self.assertEqual(status, 429)
        self.assertGreater(int(headers['Retry-After']), 0)

    def test_edit_add_detect_and_reject_untrusted_writes(self):
        self.login()
        status, _, body = self.call('/')
        self.assertEqual(status, 200)
        self.assertIn('8.8.8.8', body.decode())
        self.assertNotIn(UPSTREAM.encode(), body)
        form = {'csrf': self.server.csrf, 'upstream': UPSTREAM, 'mode': 'independent'}
        self.assertEqual(self.call('/add', {}, {'Origin': 'https://foreign.example'})[0], 403)
        self.assertEqual(self.call('/add', dict(form, csrf='invalid'))[0], 403)
        self.assertEqual(self.instance.writes, 0)
        form['version'] = web_views.node_version(self.instance.pointers()['20001'])
        before = self.instance.row(20001)
        self.assertEqual(self.call('/nodes/20001/edit', form)[0], 303)
        changed = self.instance.row(20001)
        self.assertEqual(changed['upstream_host'], 'new-proxy.example')
        self.assertEqual(changed['access'], before['access'])
        self.assertEqual(self.call('/nodes/20001/edit', dict(form, upstream='invalid'))[0], 400)
        self.assertEqual(self.instance.row(20001), changed)
        self.assertIn('节点备注（可选）', self.call('/add')[2].decode())
        self.assertIn('<option value="lite" selected>', self.call('/add')[2].decode())
        self.assertIn('<option value="independent" selected>', self.call('/nodes/20001/edit')[2].decode())
        new = dict(form, note='  小王 <办公>  ')
        status, _, body = self.call('/add', dict(new, upstream='broken-fixture-password'))
        self.assertEqual(status, 400)
        self.assertIn('小王 &lt;办公&gt;', body.decode())
        self.assertIn('<option value="independent" selected>', body.decode())
        self.assertNotIn(b'broken-fixture-password', body)
        self.instance.busy = True
        try:
            status, _, body = self.call('/add', new)
            self.assertEqual(status, 409)
            self.assertIn('小王 &lt;办公&gt;', body.decode())
            self.assertNotIn(UPSTREAM.encode(), body)
        finally:
            self.instance.busy = False
        self.assertEqual(self.call('/add', dict(new, note='甲' * 33))[0], 400)
        self.assertEqual(len(self.instance.rows()), 1)
        with patch.object(web_admin, 'add_access', side_effect=lambda _, row, shared: row.update(
                access=dict(before['access'], port=30002), shared=shared)):
            self.assertEqual(self.call('/add', dict(new, mode='shared'))[0], 303)
        self.assertEqual(len(self.instance.rows()), 2)
        self.assertTrue(self.instance.row(20002)['shared'])
        self.assertEqual(self.instance.row(20002)['access']['profile'], 'anytls')
        self.assertEqual(self.instance.row(20002, with_note=True)['note'], '小王 <办公>')
        self.assertIn('小王 &lt;办公&gt;', self.call('/nodes/20002')[2].decode())
        self.assertEqual(self.call('/nodes/20001/detect', {'csrf': self.server.csrf})[0], 303)
        self.assertEqual(self.instance.probes, 1)
        self.assertEqual(self.call('/logout', {'csrf': self.server.csrf})[0], 303)
        self.assertEqual(self.call('/nodes/20001/qr.png')[0], 303)

    def test_self_contained_fallback_with_hashed_static_content(self):
        self.login()
        for path in ('/login', '/', '/?activity=1', '/add', '/nodes/20001/edit', '/nodes/20001/qr'):
            with self.subTest(path=path):
                status, headers, body = self.call(path + ('&' if '?' in path else '?') + 'inline=1')
                self.assertEqual(status, 200)
                self.assertEqual(headers['Cache-Control'], 'no-store')
                policy = headers['Content-Security-Policy']
                self.assertNotIn('unsafe-inline', policy)
                self.assertNotRegex(body, rb'(?:src|href)="/(?:style\.css|app\.js|icon\.png)')
                self.assertIn(b'<img src="data:image/png;base64,', body)
                for tag, name in (('style', 'style.css'), ('script', 'app.js')):
                    if path == '/login' and tag == 'script':
                        self.assertNotIn(b'<script', body)
                        continue
                    blocks = re.findall(f'<{tag}>(.*?)</{tag}>'.encode(), body, re.S)
                    self.assertEqual(len(blocks), 1)
                    self.assertEqual(blocks[0], self.call('/' + name)[2])
                    digest = base64.b64encode(hashlib.sha256(blocks[0]).digest()).decode()
                    self.assertIn(f"'sha256-{digest}'", policy.split(f"{tag}-src ")[1].split(";")[0])

    def test_versioned_assets_and_fixed_login_compression(self):
        for path in ('/', '/login', '/style.css', '/app.js'):
            _, plain, body = self.call(path, headers={'Accept-Encoding': 'gzip;q=0, br'})
            self.assertNotIn('Content-Encoding', plain)
            _, headers, encoded = self.call(path, headers={'Accept-Encoding': 'br, gzip'})
            self.assertEqual(headers['Vary'], 'Accept-Encoding')
            self.assertEqual(headers['Content-Encoding'], 'gzip')
            self.assertEqual(int(headers['Content-Length']), len(encoded))
            self.assertLess(len(encoded), len(body))
            self.assertEqual(gzip.decompress(encoded), body)
        self.login()
        _, headers, body = self.call('/', headers={'Accept-Encoding': 'gzip'})
        self.assertNotIn('Content-Encoding', headers)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        for name in ('style.css', 'app.js', 'icon.png'):
            url = '/' + name + '?v=' + web_views.VERSION
            self.assertIn(url.encode(), body)
            _, headers, content = self.call(url)
            self.assertIn('immutable', headers['Cache-Control'])
            if name != 'icon.png':
                digest = base64.b64encode(hashlib.sha256(content).digest())
                self.assertIn(b'integrity="sha256-' + digest + b'"', body)
        self.assertNotIn(b'data:image/png;base64,', body)
        self.assertNotIn(b'function applyFilters', body)

    def test_activity_only_returns_snapshot_for_authenticated_click(self):
        accept = {'Accept': 'application/json'}
        self.assertEqual(self.call('/activity', {'csrf': 'x'}, accept)[0], 401)
        self.login()
        fields = {'csrf': self.server.csrf}
        sample = {20001: {'connections': 0, 'recent': None}}
        with patch.object(web_activity, 'snapshot', return_value=sample) as read:
            self.call('/')
            self.assertEqual(self.call('/activity', {'csrf': 'x'}, accept)[0], 403)
            with self.server.activity_lock:
                self.assertEqual(self.call('/activity', fields, accept)[0], 409)
            read.assert_not_called()
            status, headers, body = self.call('/activity', fields, accept)
            self.assertEqual((status, headers['Cache-Control']), (200, 'no-store'))
            entry = json.loads(body)['20001']
            self.assertEqual(set(entry), {'version', 'idle', 'lines'})
            self.assertTrue(entry['idle'])
            self.assertEqual(entry['version'], web_views.node_version(self.instance.current_pointer(20001)))
            self.assertEqual(entry['lines'][0], '当前未见连接')
            read.assert_called_once()
        self.assertEqual(self.instance.probes, 0)

    def test_home_copies_node_links_and_uses_cache_only_for_assets(self):
        status, headers, _ = self.call('/style.css?v=' + web_views.VERSION)
        self.assertEqual(status, 200)
        self.assertIn('immutable', headers['Cache-Control'])
        self.login()
        status, headers, body = self.call('/')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        html = body.decode()
        self.assertIn('data-share="ss://', html)
        self.assertIn('data-share="tuic://', html)
        self.assertIn('复制当前列表链接', html)
        self.assertNotIn('initial-fixture-secret', html)
        self.instance.data[20002] = dict(self.instance.row(20001), port=20002, access=None)
        self.instance.data[20001]['access'].pop('server_name')
        self.instance.data[20001]['access'].pop('certificate_trust')
        _, headers, body = self.call('/')
        html = body.decode()
        self.assertIn("connect-src 'self'", headers['Content-Security-Policy'])
        self.assertIn('data-share="v2rayn://tuic/', html)
        self.assertNotIn('data-share="tuic://', html)
        self.assertEqual(self.instance.probes, 0)
        self.instance.busy = True
        self.assertEqual(self.call('/')[0], 409)
        self.assertEqual(self.call('/nodes/20001')[0], 409)
        self.assertEqual(self.call('/add')[0], 200)
        self.assertEqual(self.call('/add', {'csrf': self.server.csrf, 'upstream': UPSTREAM, 'mode': 'shared'})[0], 409)

    def test_dashboard_dns_uses_active_snapshot_and_cooldown(self):
        self.login()
        probe, change = '/nodes/20001/dns-test', '/nodes/20001/dns-set'
        form = dict(csrf=self.server.csrf, version=web_views.node_version(self.instance.pointers()['20001']))
        accept = {'Accept': 'application/json'}
        before = self.instance.row(20001)
        with patch('dns_probe.probe', return_value={'ok': True, 'text': '巴西 · 查询 38 ms'}) as sample:
            self.assertIn('id="detect-dns"', self.call('/')[2].decode())
            self.assertEqual(self.call(probe)[0], 404)
            self.assertEqual(self.call(change, dict(form, csrf='bad'), accept)[0], 403)
            self.assertEqual(self.call(change, dict(form, exit_dns='bad'), accept)[0], 400)
            self.assertEqual(self.call(change, dict(form, version='stale', exit_dns='near'), accept)[0], 409)
            with self.server.probe_lock:
                self.assertEqual(self.call(probe, form, accept)[0], 409)
            sample.assert_not_called()
            self.assertTrue(json.loads(self.call(probe, form, accept)[2])['ok'])
            self.assertTrue(json.loads(self.call(probe, form, accept)[2])['cached'])
            sample.assert_called_once()
            self.assertEqual(self.instance.writes, 0)
            self.assertEqual(self.call(change, dict(form, exit_dns='br-sao', upstream=UPSTREAM), accept)[0], 200)
            after = self.instance.row(20001)
            self.assertEqual(after, dict(before, access=dict(before['access'], exit_dns='br-sao')))
            self.assertEqual(self.call(probe, form, accept)[0], 200)
            self.assertEqual(sample.call_count, 2)
            self.assertEqual(self.call(change, dict(form, exit_dns='upstream'), accept)[0], 200)
            self.assertEqual(self.instance.row(20001), before)
            self.instance.data[20001]['enabled'] = False
            self.assertEqual(self.call(probe, form, accept)[0], 400)
            self.instance.data[20001]['enabled'] = True
            sample.side_effect = lambda row: self.instance.notes.update({20001: 'changed'}) or {'ok': False}
            self.assertEqual(self.call(probe, form, accept)[0], 409)
            self.assertNotIn(20001, self.server.dns_cache)

    def test_dns_doh_via_local_proxy_with_tls(self):
        import dns_probe as d
        import ssl
        import socket
        import http.server
        import struct
        cert = test_certificates.CertificateTests
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert.root / 'cert.pem', cert.root / 'key.pem')
        ca = ssl.create_default_context(cadata=cert.cert)
        left, right = socket.socketpair()
        left.settimeout(4)
        right.settimeout(4)
        seen = []

        class Resolver(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                packet = self.rfile.read(int(self.headers['Content-Length']))
                seen.append((self.path, packet[12:]))
                payload = (struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0) + packet[12:]
                           + struct.pack('!HHHIH', 0xc00c, 1, 1, 30, 4) + b'\x7f\x00\x00\x01')
                self.send_response(200)
                self.send_header('Content-Type', 'application/dns-message')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def socks():
            with right:
                seen.append(manager.recv(right, 3))
                right.sendall(b'\x05\x02')
                seen.append(manager.recv(right, 5))
                right.sendall(b'\x01\x00')
                seen.append(manager.recv(right, 10))
                right.sendall(b'\x05\x00\x00\x01' + bytes(6))
                with context.wrap_socket(right, server_side=True) as tls:
                    Resolver(tls, ('127.0.0.1', 0), None)

        row = dict(port=20001, bind='127.0.0.1', client_user='a', client_password='b', access={'exit_dns': 'br-sao'})
        worker = threading.Thread(target=socks, daemon=True)
        worker.start()
        with patch.dict(d.ENDPOINTS, {'br-sao': ('test', '192.0.2.1', cert.domain)}), \
                patch.object(ssl, 'create_default_context', return_value=ca), \
                patch.object(socket, 'create_connection', return_value=left) as dial:
            self.assertGreater(d.sample(row, b'1.a1234567.bash.ws'), 0)
            dial.assert_called_once_with(('127.0.0.1', 20001), timeout=d.TIMEOUT)
        worker.join(4)
        self.assertEqual(seen, [b'\x05\x01\x02', b'\x01\x01a\x01b', b'\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb',
                                ('/dns-query', b'\x011\x08a1234567\x04bash\x02ws\x00\x00\x01\x00\x01')])

    def test_region_choices_are_consistent_and_only_one_resolver_is_attached(self):
        import exit_dns as dns
        import ipaddress
        self.login()
        html = self.call('/')[2].decode()
        edit = self.call('/nodes/20001/edit')[2].decode()
        self.assertEqual(html.count('id="dns-options"'), 1)
        keys = [key for _, group in dns.GROUPS for key in group]
        self.assertCountEqual(keys, list(dns.OPTIONS))
        self.assertEqual(list(dns.OPTIONS)[:5], ['upstream', 'br-sao', 'us-nyc', 'us-lax', 'near'])
        for key, (_, ip, host) in dns.ENDPOINTS.items():
            self.assertTrue(ipaddress.IPv4Address(ip).is_global)
            self.assertIn(f'value="{key}"', html)
            self.assertIn(f'value="{key}"', edit)
            front = dns.change({}, key)
            config = {'route': {'rules': []}}
            dns.attach(config, front, [{'tag': 'tls'}], {'tag': 'my-exit'})
            server, = config['dns']['servers']
            self.assertEqual((server['server'], server['tls']['server_name'], server['detour']),
                             (ip, host, 'my-exit'))
            self.assertNotIn('exit_dns', dns.change(front, 'upstream'))
        change = '/nodes/20001/dns-set'
        form = dict(csrf=self.server.csrf, version=web_views.node_version(self.instance.current_pointer(20001)))
        for key in ('mx-mex', 'ca-yyz', 'sg-sin', 'jp-tyo', 'id-gi', 'de-fra', 'fr-par', 'cloudflare', 'upstream'):
            self.assertEqual(self.call(change, dict(form, exit_dns=key), {'Accept': 'application/json'})[0], 200)
            self.assertEqual(self.instance.row(20001)['access'].get('exit_dns', 'upstream'), key)
        self.assertEqual(self.instance.probes, 0)

    def test_mexico_http2_check_is_pinned_to_the_local_relay(self):
        import dns_probe as d
        row = dict(port=20001, bind='127.0.0.1', client_user='fixture', client_password='dummy#secret',
                   access={'exit_dns': 'mx-mex'})
        token = b'1.a1234567.bash.ws'
        packet = d.dns_packet(token)
        answer = packet[:2] + b'\x81\x80\0\1\0\1' + packet[8:] + b'\n0.031 0.093'
        with patch('subprocess.run', return_value=Mock(returncode=0, stdout=answer)) as run:
            self.assertEqual(d.sample(row, token), 62)
            args = run.call_args[0][0]
            self.assertIn('--http2', args)
            self.assertIn('helios.plan9-dns.com:443:216.238.80.219:443', args)
            self.assertNotIn('dummy', str(args))
            self.assertIn(b'socks5://fixture:dummy%23secret@127.0.0.1:20001', run.call_args[1]['input'])
            self.assertIn(b'noproxy = ""', run.call_args[1]['input'])
            run.return_value.stdout = b'not DNS'
            with self.assertRaises(ValueError):
                d.sample(row, token)
            run.return_value.returncode = 2
            with patch.object(d, 'api', return_value=b'a1234567'):
                self.assertIn('HTTP/2', d.probe(row)['text'])

    def test_dns_reports_observations_only(self):
        import dns_probe as d
        data = json.dumps([dict(type='ip', country='cn', ip='1.1.1.1'),
                           dict(type='dns', country='br', ip='8.8.8.8'),
                           dict(type='dns', country='us', ip='127.0.0.1')])
        with patch.object(d, 'api', side_effect=[b'a0123456789', data, b'b0123456789', b'[]', b'../bad']), \
                patch.object(d, 'sample', return_value=67) as sample:
            row = {'access': {'exit_dns': 'us-nyc'}}
            self.assertEqual(d.probe(row)['text'], '巴西 · 查询 67 ms')
            sample.assert_called_once_with(row, b'1.a0123456789.bash.ws')
            self.assertEqual(d.probe({})['text'], '国家未知 · 解析含建连 67 ms')
            self.assertFalse(d.probe({})['ok'])
            self.assertEqual(sample.call_count, 2)

    def test_home_detects_one_at_a_time_and_refreshes_links(self):
        accept = {'Accept': 'application/json'}
        self.assertEqual(self.call('/nodes/20001/detect', {'csrf': 'invalid'}, accept)[0], 401)
        self.login()
        row = self.instance.row(20001)
        self.instance.data[20002] = dict(row, port=20002, access=dict(row['access'], port=30002))
        self.instance.notes[20002] = '办公'
        html = self.call('/')[2].decode()
        self.assertIn('id="detect-missing"', html)
        self.assertIn('data-detect="/nodes/20002/detect"', html)
        self.assertIn('出口未检测', html)
        self.assertEqual(self.instance.probes, 0)
        form = {'csrf': self.server.csrf}
        status, headers, body = self.call('/nodes/20002/detect', form, accept)
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        result = json.loads(body)
        self.assertTrue(result['ok'])
        self.assertEqual(result['text'], '美国 · 9.9.9.9')
        self.assertIn('9.9.9.9-20002-TUIC', result['links']['tuic'])
        self.assertIn('%E5%8A%9E%E5%85%AC-', result['links']['tuic'])
        self.instance.failed_ports.add(20001)
        result = json.loads(self.call('/nodes/20001/detect', form, accept)[2])
        self.assertFalse(result['ok'])
        self.assertEqual(result['text'], '检测失败')
        self.assertIn('检测失败', self.call('/')[2].decode())
        self.assertEqual(self.instance.probes, 2)

    def test_home_renames_without_probing_or_changing_the_node(self):
        self.login()
        form = {'csrf': self.server.csrf, 'note': ' 办公 <A> '}
        form['version'] = web_views.node_version(self.instance.pointers()['20001'])
        target = '/nodes/20001/note'
        accept = {'Accept': 'application/json'}
        self.assertEqual(self.call(target, dict(form, csrf='bad'), accept)[0], 403)
        original = self.instance.row(20001)
        status, _, body = self.call(target, form, accept)
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result['note'], '办公 <A>')
        self.assertIn('%3CA%3E-', result['links']['tuic'])
        self.assertIn('8.8.8.8-20001-TUIC', result['links']['tuic'])
        self.assertIn('办公 &lt;A&gt;', self.call('/')[2].decode())
        self.assertIn('办公 &lt;A&gt;-美国-', self.call('/nodes/20001/qr')[2].decode())
        self.assertEqual(self.call(target, dict(form, note=''), accept)[0], 409)
        self.assertEqual(self.call(target, dict(form, note='', version=result['version']), accept)[0], 200)
        self.assertNotIn('办公', self.call('/')[2].decode())
        self.assertEqual(self.instance.row(20001), original)
        self.assertEqual((self.instance.probes, self.instance.writes), (0, 0))

    def test_note_is_persisted_without_replacing_the_service_revision(self):
        root = self.instance.root / 'manager'
        backend = Mock()
        instance = manager.Manager(root, root / 'logs', backend=backend)
        row = dict(self.instance.row(20001), enabled=False)
        port = row['port']
        instance.apply({port: row}, verify=False, notes={port: '  小王  '})
        self.assertEqual(instance.row(port, with_note=True)['note'], '小王')
        self.assertEqual(instance.row(port), row)
        pointer = instance.pointers()[str(port)]
        backend.apply.reset_mock()
        with self.assertRaises(manager.Error):
            instance.set_note(port, '甲' * 33)
        instance.set_note(port, '巴西办公')
        self.assertEqual(instance.pointers()[str(port)]['revision'], pointer['revision'])
        self.assertEqual(instance.row(port), row)
        backend.apply.assert_not_called()
        instance.apply({port: row}, verify=False)
        self.assertEqual(instance.row(port, with_note=True)['note'], '巴西办公')
        instance.set_note(port, '')
        self.assertNotIn('note', instance.row(port, with_note=True))

    def test_delete_confirms_exact_targets_and_batches_one_write(self):
        self.assertEqual(self.call('/delete?ports=20001')[0], 303)
        self.login()
        row = self.instance.row(20001)
        self.instance.data[20002] = dict(row, port=20002, shared=True)
        self.instance.data[20003] = dict(row, port=20003, access=None)
        self.instance.notes[20002] = '备用 <A>'
        path = '/delete?ports=20001,20002&activity=1'
        self.assertEqual(self.call('/delete?ports=20001,29999')[0], 400)
        status, _, body = self.call(path)
        self.assertEqual(status, 200)
        preview = body.decode()
        self.assertIn('备用 &lt;A&gt;', preview)
        self.assertIn('共享入口', preview)
        self.assertNotIn('initial-fixture-secret', preview)
        _, version = web_admin.delete_selection(self.instance, '20001,20002')
        self.assertIn(f'name="version" value="{version}"', preview)
        form = dict(csrf=self.server.csrf, ports='20001,20002', version=version, activity='1')
        self.assertEqual(self.call('/delete', dict(form, csrf='invalid'))[0], 403)
        self.assertEqual(self.call('/delete', dict(form, ports='20003'))[0], 409)
        self.instance.notes[20002] = '已换用途'
        self.assertEqual(self.call('/delete', form)[0], 409)
        self.assertEqual(self.instance.writes, 0)
        _, version = web_admin.delete_selection(self.instance, '20001,20002')
        status, headers, _ = self.call('/delete', dict(form, version=version))
        self.assertEqual((status, headers['Location']), (303, '/?deleted=2&activity=1'))
        self.assertEqual(list(self.instance.data), [20003])
        self.assertEqual((self.instance.writes, self.instance.probes), (1, 0))

    def test_expiring_cert_warning_and_pending_country(self):
        self.login()
        self.server.certificate_expiry = 1
        self.instance.outcomes[20001]['pending_country'] = True
        page = self.call('/')[2].decode()
        self.assertIn('证书已过期', page)
        self.assertIn('data-exit-ready="no"', page)
        self.assertIn('8.8.8.8', page)
        self.assertEqual(self.instance.probes, 0)

    def test_exit_dns_form(self):
        self.login()
        before = self.instance.row(20001)
        edit = '/nodes/20001/edit'
        form = dict(csrf=self.server.csrf, mode=web_views.mode_for(before),
                    version=web_views.node_version(self.instance.pointers()['20001']))
        self.assertIn('name="exit_dns"', self.call('/add')[2].decode())
        self.assertEqual(self.call(edit, dict(form, exit_dns='http://localhost'))[0], 400)
        self.assertEqual(self.instance.writes, 0)
        self.assertEqual(self.call(edit, dict(form, exit_dns='br-sao'))[0], 303)
        self.assertIn('DNS · 巴西', self.call('/')[2].decode())
        self.assertIn('value="br-sao" selected', self.call(edit)[2].decode())
        self.assertEqual(self.call(edit, form)[0], 303)
        self.assertEqual(self.instance.row(20001)['access']['exit_dns'], 'br-sao')
        self.assertEqual(self.call(edit, dict(form, exit_dns='upstream'))[0], 303)
        self.assertEqual(self.instance.row(20001), before)

    def test_standalone_socks5_is_opt_in_and_separate(self):
        self.login()
        before = self.instance.row(20001)
        edit = '/nodes/20001/edit'
        form = dict(csrf=self.server.csrf, mode=web_views.mode_for(before), socks_form='1', socks_enable='1',
                    version=web_views.node_version(self.instance.pointers()['20001']))
        self.assertNotIn('data-socks-link=', self.call('/')[2].decode())
        self.assertEqual(self.call(edit, dict(form, socks_sources='*'))[0], 400)
        self.assertEqual(self.call(edit, dict(form, socks_sources='192.0.2.4', version='old'))[0], 409)
        self.assertEqual(self.instance.writes, 0)
        form['socks_sources'] = '192.0.2.4'
        self.assertEqual(self.call(edit, form)[0], 303)
        after = self.instance.row(20001)
        entry = after['access']['socks5']
        self.assertEqual(dict(after, access=before['access']), before)
        for key, value in before['access'].items():
            self.assertEqual(after['access'][key], value)
        html = self.call('/')[2].decode()
        self.assertIn('data-socks-link="socks5://', html)
        self.assertNotIn('data-share="socks5://', html)
        self.assertIn('复制 SOCKS5', html)
        self.assertIn('复制 SS', html)
        self.assertIn('复制 TUIC', html)
        self.assertNotIn(before['upstream_password'], html)
        detail = self.call('/nodes/20001')[2].decode()
        self.assertIn(entry['password'], detail)
        self.assertIn('socks://', detail)
        self.assertIn('192.0.2.4/32', self.call(edit)[2].decode())
        self.assertEqual(self.call(edit, form)[0], 303)
        self.assertEqual(self.instance.writes, 1)
        self.instance.data[20001]['enabled'] = False
        self.assertNotIn(entry['password'], self.call('/')[2].decode())
        self.assertNotIn(entry['password'], self.call('/nodes/20001')[2].decode())
        self.instance.data[20001]['enabled'] = True
        form.pop('socks_enable')
        self.assertEqual(self.call(edit, form)[0], 303)
        self.assertEqual(self.instance.row(20001), before)
        self.assertEqual(self.instance.probes, 0)

    def test_anytls_review_and_reversible_edit(self):
        self.login()
        ports = '20001,20002'
        self.instance.data[20002] = dict(self.instance.row(20001), port=20002, shared=True, enabled=False,
                                         access=dict(self.instance.row(20001)['access'], port=30002))
        before = self.instance.row(20001)
        self.assertIn('旧 SS 链接将失效', self.call('/anytls?ports=' + ports)[2].decode())
        _, version = web_admin.delete_selection(self.instance, ports, '/anytls')
        form = dict(csrf=self.server.csrf, ports=ports, version=version)
        self.assertEqual(self.call('/anytls', dict(form, version='stale'))[0], 409)
        self.assertEqual(self.call('/anytls', form)[0], 303)
        self.assertEqual(self.call('/anytls?ports=' + ports)[0], 400)
        self.assertEqual(self.instance.writes, 1)
        self.assertFalse(self.instance.row(20002)['enabled'])
        self.assertTrue(self.instance.row(20002)['shared'])
        first, second = [r['access'] for r in self.instance.rows()]
        self.assertNotEqual(first['anytls_password'], second['anytls_password'])
        for key, value in before['access'].items():
            self.assertEqual(first[key], value)
        home = self.call('/')[2].decode()
        self.assertIn('data-share="anytls://', home)
        self.assertNotIn('data-share="ss://', home)
        self.assertIn('AnyTLS 普通链接', self.call('/nodes/20001')[2].decode())
        self.assertIn('<option value="anytls" selected>', self.call('/nodes/20001/edit')[2].decode())
        edit = dict(csrf=self.server.csrf, mode=web_views.mode_for(before), protocol='invalid',
                    version=web_views.node_version(self.instance.pointers()['20001']))
        self.assertEqual(self.call('/nodes/20001/edit', edit)[0], 400)
        self.assertEqual(self.call('/nodes/20001/edit', dict(edit, protocol='compat'))[0], 303)
        self.assertEqual(self.instance.row(20001), before)
        self.assertEqual(self.instance.probes, 0)

    def test_lite_review_preserves_previous_layout_and_pause(self):
        self.login()
        ports = '20001,20002'
        self.instance.data[20001].pop('shared', None)
        self.instance.data[20002] = dict(self.instance.row(20001), port=20002, shared=True, enabled=False,
                                         access=dict(self.instance.row(20001)['access'], port=30002))
        original = self.instance.rows()
        self.assertEqual(self.call('/revert?ports=' + ports)[0], 400)
        for action in ['/lite', '/revert']:
            status, _, body = self.call(action + '?ports=' + ports)
            self.assertEqual(status, 200)
            self.assertIn('→', body.decode())
            _, version = web_admin.delete_selection(self.instance, ports, action)
            form = dict(csrf=self.server.csrf, ports=ports, version=version)
            self.assertEqual(self.call('/delete', form)[0], 409)
            self.assertEqual(self.call(action, form)[0], 303)
            self.assertEqual(self.call(action, form)[0], 400)
            self.assertFalse(self.instance.row(20002)['enabled'])
            if action == '/lite':
                self.assertEqual([r['previous_mode'] for r in self.instance.rows()], ['independent', 'shared'])
        self.assertEqual(self.instance.rows(), original)
        self.assertEqual(self.instance.writes, 2)

    def test_pause_and_resume_require_review_of_the_same_action(self):
        self.login()
        ports = '20001,20002'
        row = self.instance.row(20001)
        self.instance.data[20002] = dict(row, port=20002, shared=True)
        self.instance.notes[20002] = '小王'
        self.assertIn('v' + web_views.VERSION, self.call('/')[2].decode())
        for action in ('/pause', '/resume'):
            status, _, body = self.call(action + '?ports=' + ports)
            self.assertEqual(status, 200)
            self.assertIn('小王', body.decode())
            _, version = web_admin.delete_selection(self.instance, ports, action)
            form = dict(csrf=self.server.csrf, ports=ports, version=version)
            self.assertEqual(self.call('/delete', form)[0], 409)
            self.assertEqual(self.call(action, form)[0], 303)
            self.assertEqual(self.call(action, form)[0], 400)
            self.assertTrue(all(r['enabled'] == (action == '/resume') for r in self.instance.rows()))
        self.assertEqual(self.instance.row(20001), row)
        self.assertEqual(self.instance.notes[20002], '小王')
        self.assertEqual(self.instance.writes, 2)

    def test_usage_reads_existing_sockets_and_log_only_when_requested(self):
        self.login()
        second = dict(self.instance.row(20001), port=20002, access=None)
        self.instance.data[20002] = second
        log = self.instance.log / 'relay-20001.log'
        log.write_bytes(
            b'2026-11-27 12:01:00 port=20001 error=00000 in=300 out=20 duration=1\n'
            b'2026-11-27 12:02:00 port=20001 error=00000 in=0 out=0 duration=1\n'
            b'2026-11-27 12:03:00 port=20001 error=00000 in=4 out=6 duration=300'
        )
        socket_output = '0 0 127.0.0.1:20001 127.0.0.1:48100\n0 0 [::1]:20001 [::1]:48101\n'
        result = subprocess.CompletedProcess([], 0, stdout=socket_output, stderr='')
        with patch.object(web_activity.subprocess, 'run', return_value=result) as command:
            self.assertNotIn('当前未见连接', self.call('/')[2].decode())
            command.assert_not_called()
            status, _, body = self.call('/?activity=1')
            self.assertEqual(status, 200)
            self.assertIn('有连接（2）', body.decode())
            self.assertIn('当前未见连接', body.decode())
            self.assertIn('2026-11-27 12:01:00', body.decode())
            self.assertNotIn('2026-11-27 12:03:00', body.decode())
            command.assert_called_once()
        self.assertEqual(self.instance.probes, 0)
        self.assertIsNone(web_activity.last_forwarded(log, 20001, 10))
        with patch.object(web_activity.subprocess, 'run', side_effect=OSError()):
            unavailable = web_activity.snapshot(self.instance.rows(), self.instance.log)
        self.assertIsNone(unavailable[20001]['connections'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
