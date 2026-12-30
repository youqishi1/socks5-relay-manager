"""Regression checks for low-resource management. Only temporary relay state is used."""
from pathlib import Path
import sys
import json
import copy
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import access
import certificates
import manager as m
import web_admin
import web_activity
import shared_access as group
import test_certificates


class Maintenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_certificates.CertificateTests.setUpClass()
        cls.fixture = test_certificates.CertificateTests()

    @classmethod
    def tearDownClass(cls):
        test_certificates.CertificateTests.tearDownClass()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.backend = Mock()
        self.manager = m.Manager(root, root / 'logs', backend=self.backend)
        self.row = dict(self.fixture.row(), bind='127.0.0.1', sources=['127.0.0.1'],
                        upstream_host='relay.example', upstream_port=1080, upstream_user='test',
                        upstream_password='fixture', shared=True)
        self.other = dict(self.row, port=20002, access=dict(self.row['access'], port=30002))
        for item in (patch.object(m, 'check_config'), patch.object(m, 'resolve', return_value='192.0.2.1'),
                     patch.object(m.subprocess, 'run', return_value=Mock(returncode=0)),
                     patch.object(self.manager, 'verify', return_value=('192.0.2.2', 8))):
            item.start()
            self.addCleanup(item.stop)

    def test_runtime_tuning_preserves_stored_revisions_and_auth(self):
        row = dict(self.row, resolved_ip='192.0.2.1')
        saved = m.render(row)
        active = m.render(row, runtime=True)
        self.assertIn('nscache 65536\n', saved)
        self.assertNotIn('nscache', active)
        self.assertIn('fakeresolve\n', active)
        self.assertIn('parent 1000 socks5+', active)
        self.assertEqual(saved.replace('nscache 65536\n', '').replace(
            'socks -u2 ', 'socks -u2 -ocTCP_NODELAY -osTCP_NODELAY '), active)
        self.manager.apply({20001: row})
        pointer = self.manager.current_pointer(20001)
        directory = self.manager.revision(20001, pointer)
        config = directory / '3proxy.cfg'
        original = config.read_text(encoding='utf-8')
        with patch.object(m.os, 'execv') as launch:
            def check(binary, args):
                runtime = Path(args[1]).read_text(encoding='utf-8')
                expected = m.render(row, self.manager.log, runtime=args[1] != str(config))
                self.assertEqual(runtime, expected)
                if Path('/proc/self/fd').is_dir():
                    self.assertNotEqual(args[1], str(config))
            launch.side_effect = check
            self.manager.run(20001)
            launch.assert_called_once()
            self.assertEqual(original, config.read_text(encoding='utf-8'))
            config.write_text(original + 'allow *\n', encoding='utf-8')
            with self.assertRaisesRegex(m.Error, '拒绝启动'):
                self.manager.run(20001)
            launch.assert_called_once()

    def test_local_probe_uses_single_authenticated_curl_request(self):
        with patch.object(m, 'socks_auth') as auth, patch.object(m.subprocess, 'run',
                return_value=Mock(returncode=0, stdout='192.0.2.1')) as curl:
            ip, _ = m.Manager.verify(self.manager, self.row)
            self.assertEqual(ip, '192.0.2.1')
            auth.assert_not_called()
            self.assertIn('socks5h://', curl.call_args.kwargs['input'])
            self.assertIn('@127.0.0.1:20001', curl.call_args.kwargs['input'])
            m.health('192.0.2.2', 1080, 'user', 'secret')
            auth.assert_called_once_with('192.0.2.2', 1080, 'user', 'secret')

    def test_lite_layout_isolated_profiles_and_rollback(self):
        row = group.switch(dict(self.row, resolved_ip='192.0.2.1', upstream_password='only-upstream'), 'lite')
        for invalid in (dict(row, shared=False), dict(row, lite=False), dict(row, previous_mode='lite')):
            with self.assertRaises(m.Error):
                m.validate(invalid)
        self.assertNotIn('only-upstream', str(access.configs([row], '203.0.113.1')))
        for profile, types in [('compat', ['shadowsocks', 'tuic']), ('tuic-only', ['tuic']),
                               ('hysteria2-only', ['hysteria2'])]:
            item = copy.deepcopy(row)
            item['access'].update(profile=profile, certificate_trust='system', server_name='test.example',
                                  hy2_password='a' * 40)
            cfg = json.loads(group.render_group([(item, 'one'), (self.other, 'two')]))
            inlets = cfg['inbounds'][:-2]
            self.assertEqual([x['type'] for x in inlets], types + ['socks'])
            self.assertEqual(inlets[-1]['listen'], '127.0.0.1')
            self.assertEqual(inlets[-1]['users'][0]['username'], item['client_user'])
            a, b = cfg['outbounds']
            self.assertEqual((a['server'], a['server_port'], a['password']), ('192.0.2.1', 1080, 'only-upstream'))
            self.assertEqual((b['server'], b['server_port']), ('127.0.0.1', 20002))
            rules = cfg['route']['rules']
            self.assertEqual(rules[1]['inbound'], [x['tag'] for x in inlets])
            self.assertEqual([r['outbound'] for r in rules[1:-1]], [a['tag'], b['tag']])
            self.assertEqual(rules[-1], {'action': 'reject'})
        service = self.manager
        service.apply({20001: self.row}, notes={20001: '测试'}, private_notes={20001: True})
        before = service.pointers()
        with patch.object(m, 'socks_auth', side_effect=m.Error('auth')):
            with self.assertRaisesRegex(m.Error, 'auth'):
                service.apply({20001: row})
        self.backend.retire_local_units.assert_not_called()
        self.assertEqual(before, service.pointers())
        self.backend.reset_mock()
        service.verify.side_effect = m.Error('offline')
        with self.assertRaisesRegex(m.Error, '回滚'):
            web_admin.save_node(service, {'mode': 'lite'}, service.row(20001))
        self.assertEqual(before, service.pointers())
        self.backend.retire_local_units.assert_called_once_with([20001])
        service.verify.side_effect = None
        web_admin.save_node(service, {'mode': 'lite'}, service.row(20001))
        self.assertTrue(service.current_pointer(20001)['private_note'])
        self.assertEqual(service.row(20001)['previous_mode'], 'shared')
        original = service.pointers()
        web_admin.save_node(service, {'mode': 'lite'}, service.row(20001))
        self.assertEqual(original, service.pointers())
        web_admin.save_node(service, {'mode': 'independent'}, service.row(20001))
        self.assertNotIn('lite', service.row(20001))
        self.assertNotIn('previous_mode', service.row(20001))

    def test_lite_activity_no_history_or_false_idle(self):
        row = group.switch(dict(self.row, resolved_ip='192.0.2.1'), 'lite')
        rows = [row, dict(row, port=20002), dict(row, port=20003, upstream_port=9988),
                dict(row, port=20004, enabled=False)]
        pid = Mock(returncode=0, stdout='MainPID=123')
        ss = Mock(returncode=0, stdout='0 0 127.0.0.1:40000 [::ffff:192.0.2.1]:9988 users:((pid=123,fd=3))\n'
                  '0 0 127.0.0.1:40001 192.0.2.1:9988 users:((pid=1234,fd=4))')
        with patch.object(m.subprocess, 'run', side_effect=[pid, ss]) as run, patch.object(web_activity, 'last_forwarded') as log:
            result = web_activity.snapshot(rows, self.manager.log)
            self.assertEqual(run.call_count, 2)
            log.assert_not_called()
            self.assertEqual(result[20003]['connections'], 1)
            for port in (20001, 20002, 20004):
                self.assertIsNone(result[port]['connections'])
        with patch.object(m.subprocess, 'run', side_effect=OSError):
            self.assertIsNone(web_activity.snapshot(rows, self.manager.log)[20003]['connections'])

    def test_delayed_cutover_noop_and_bad_exit(self):
        service = self.manager
        service.apply({20001: self.row})
        before = service.pointers()
        self.backend.reset_mock()
        web_admin.save_node(service, dict(upstream='relay.example:1080:test:fixture', mode='shared'), service.row(20001))
        self.assertEqual(service.pointers(), before)
        self.assertFalse(self.backend.mock_calls)
        service.verify.side_effect = m.Error('offline')
        with self.assertRaisesRegex(m.Error, '自动回滚'):
            service.apply({20002: self.other})
        self.backend.stop_shared.assert_not_called()
        self.assertEqual(service.pointers(), before)
        service.verify.side_effect = lambda row: (self.backend.stop_shared.assert_not_called() or ('192.0.2.2', 8))
        service.apply({20002: self.other})
        self.backend.stop_shared.assert_called_once()
        service.verify.reset_mock()
        with patch('exit_location.country_for', return_value='测试'):
            self.assertEqual(service.exit_location(service.row(20002))['country'], '测试')
        service.verify.assert_not_called()

    def test_cert_only_and_public_material_skip_upstream_and_local_rsa(self):
        service = self.manager
        service.apply({20001: self.row, 20002: self.other})
        self.backend.reset_mock()
        service.verify.reset_mock()
        front = self.row['access']
        material = (front['certificate'], front['private_key'], front['fingerprint'])
        with patch.object(m, 'resolve', side_effect=AssertionError('unrelated DNS lookup')):
            certificates.apply_material(service, {'domain': self.fixture.domain}, material)
        service.verify.assert_not_called()
        self.backend.apply.assert_not_called()
        self.backend.start_shared.assert_called_once()
        with patch.object(m.subprocess, 'run', side_effect=AssertionError('unnecessary openssl')), \
                patch.object(access, 'free_public_port', return_value=30003):
            public = access.generate([], 20003, dict(certificate=material[0], private_key=material[1],
                fingerprint=material[2], server_name=self.fixture.domain, certificate_trust='system'))
        self.assertEqual(public['server_name'], self.fixture.domain)

    def test_private_notes_backup_legacy_and_undelete(self):
        service = self.manager
        service.apply({20001: self.row})
        tagged = service.set_note(20001, 'PrivateName', private=True)
        for value in access.configs([tagged], '192.0.2.3').values():
            self.assertNotIn('PrivateName', value)
        backup = service.backup()
        service.set_note(20001, 'Other')
        self.backend.reset_mock()
        service.restore(backup)
        self.assertFalse(self.backend.mock_calls)
        self.assertTrue(service.row(20001, with_note=True)['private_note'])
        service.apply({20001: None})
        service.apply({20002: self.other})
        service.restore(backup, missing_only=True)
        self.assertEqual(service.row(20001, with_note=True)['note'], 'PrivateName')
        self.assertEqual(len(service.rows()), 2)
        old = service.root / 'old.json'
        m.write_json(old, {'schema': 1, 'relays': [dict(service.row(20001), upstream_host='different.example')]})
        service.restore(old)
        self.assertNotIn('note', service.row(20001, with_note=True))

    def test_reused_port_and_history_protection(self):
        service = self.manager
        row = dict(self.row, enabled=False)
        service.apply({20001: row})
        log = service.log / 'relay-20001.log'
        log.write_bytes(b'2026-01-01 01:00:00 port=20001 error=0 in=7 out=5 duration=1\n')
        service.apply({20001: None})
        service.apply({20001: row})
        self.assertIsNone(web_activity.last_forwarded(log, 20001, 32768))
        manual = service.backup()
        for _ in range(12):
            service.apply({20001: row})
        active = service.revision(20001, service.current_pointer(20001)) / 'relay.json'
        self.assertFalse(m.old_history(service, time.time()))
        candidates = m.old_history(service, time.time() + 31 * 86400)
        self.assertTrue(candidates)
        self.assertNotIn(active, candidates)
        self.assertNotIn(manual, candidates)
        self.assertIn(active, list(service.root.rglob('relay.json')))
        (service.root / 'pending.json').touch()
        with self.assertRaises(m.Error):
            m.old_history(service, time.time() + 31 * 86400)

    def test_show_ten_lite_nodes_in_three_commands(self):
        import contextlib
        import io
        rows = [dict(group.switch(self.row, 'lite'), port=20000+i,
                     access=dict(self.row['access'], port=30000+i)) for i in range(1, 11)]
        service = Mock(backend=m.Systemd())
        service.rows.return_value = rows
        output = io.StringIO()
        def snapshot(args, **kwargs):
            if args[0] == 'systemctl':
                return Mock(returncode=0, stdout='ActiveState=active\nMainPID=812\n')
            ports = [('127.0.0.1', row['port']) for row in rows] if '-lntp' in args else []
            ports.extend(('*', row['access']['port']) for row in rows)
            return Mock(returncode=0, stdout=''.join(
                f'LISTEN 0 10 {addr}:{p} *:* users:(("sing-box",pid=812,fd=10))\n' for addr, p in ports))
        with patch.object(m.subprocess, 'run', side_effect=snapshot) as run, contextlib.redirect_stdout(output):
            m.show_rows(service)
            self.assertEqual(run.call_count, 3)
            self.assertEqual(output.getvalue().count('监听 是'), 20)

    def test_check_ten_shared_listeners_in_three_commands(self):
        ports = [(p, False) for p in range(30001, 30011)]
        def snapshot(args, **kwargs):
            if args[0] == 'systemctl':
                return Mock(returncode=0, stdout='ActiveState=active\nMainPID=812\n')
            return Mock(returncode=0, stdout=''.join(
                f'LISTEN 0 10 *:{p} *:* users:(("sing-box",pid=812,fd=10))\n' for p, _ in ports))
        with patch.object(m.subprocess, 'run', side_effect=snapshot) as run:
            self.assertTrue(m.Systemd.shared_ready('shared', ports))
            self.assertEqual(run.call_count, 3)
            self.assertFalse(m.Systemd.shared_ready('shared', ports + [(30011, True)]))
        def wrong(args, **kwargs):
            result = snapshot(args, **kwargs)
            if '-lnup' in args:
                result.stdout = result.stdout.replace('pid=812', 'pid=8120')
            return result
        with patch.object(m.subprocess, 'run', side_effect=wrong):
            self.assertFalse(m.Systemd.shared_ready('shared', ports))


if __name__ == '__main__':
    unittest.main(verbosity=2)
