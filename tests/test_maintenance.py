"""Regression checks for low-resource management. Only temporary relay state is used."""
from pathlib import Path
import sys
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
