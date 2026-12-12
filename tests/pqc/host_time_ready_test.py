import importlib.util
import pathlib
import subprocess
import unittest

SOURCE = pathlib.Path(__file__).parents[2] / 'scripts' / 'pq-host-time-ready.py'
spec = importlib.util.spec_from_file_location('pq_host_time_ready', SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class HostTimeTests(unittest.TestCase):
    def test_system_unit_keeps_default_identity_for_chronyc_privilege_drop(self):
        # On the deployment host explicit User=root caused chronyc setuid(2)
        # to fail. Check the unit as well as the helper's clock thresholds.
        unit = SOURCE.parents[1] / 'ops' / 'pq-host-time-ready.service'
        lines = [line.strip() for line in unit.read_text().splitlines()]
        self.assertFalse(any(line.startswith('User=') for line in lines))
        for option in ('ProtectClock=yes', 'NoNewPrivileges=yes', 'ProtectSystem=strict',
                       'RuntimeDirectoryPreserve=yes', 'Restart=on-failure', 'RestartPreventExitStatus=1'):
            self.assertIn(option, lines)

    def test_waiter_uses_only_readonly_bounded_chrony_commands(self):
        calls = []
        def run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, b'Reference ID    : 01020304 (synthetic)\nLeap status     : Normal\n', b'')
        module.synchronized(run)
        self.assertEqual(calls[0][0], ['/usr/bin/chronyc', '-n', 'waitsync', '60', '0.01', '100', '1'])
        self.assertEqual(calls[1][0], ['/usr/bin/chronyc', '-n', 'tracking'])
        self.assertEqual(calls[0][1]['timeout'], 65)
        self.assertNotIn('makestep', repr(calls))
        self.assertEqual(set(calls[0][1]['env']), {'PATH', 'LC_ALL'})

    def test_unsynchronized_local_reference_and_failure_are_rejected(self):
        for status, text in [(1, b''), (0, b'Reference ID : 7F7F0101\nLeap status : Normal\n'), (0, b'Reference ID : 01020304\nLeap status : Not synchronised\n')]:
            def run(argv, **kwargs):
                return subprocess.CompletedProcess(argv, status, text, b'')
            with self.assertRaises(module.NotReady):
                module.synchronized(run)

    def test_old_boot_and_clock_step_do_not_look_ready(self):
        marker = {'version': 1, 'bootId': '11111111-1111-4111-8111-111111111111', 'monotonicMs': 1000, 'wallTimeMs': 100000, 'source': 'chrony-waitsync', 'maxCorrectionMs': 10, 'maxSkewPpm': 100}
        now = {'bootId': '11111111-1111-4111-8111-111111111111', 'monotonicMs': 2000, 'wallTimeMs': 101000, 'rtcTimeMs': 101000}
        self.assertTrue(module.same_boot_ready(marker, now))
        self.assertFalse(module.same_boot_ready(marker, {**now, 'bootId': '22222222-2222-4222-8222-222222222222'}))
        self.assertFalse(module.same_boot_ready(marker, {**now, 'wallTimeMs': 104000, 'rtcTimeMs': 104000}))

    def test_only_exact_explicit_repair_flags_are_accepted(self):
        for args in [['--replace-after-clock-repair'], ['--business-quiesced'], ['--output', '/etc/anything']]:
            with self.assertRaises(module.NotReady):
                module.main(args)

if __name__ == '__main__':
    unittest.main()
