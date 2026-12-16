import io
from contextlib import nullcontext, redirect_stderr
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch


SOURCE = Path(__file__).resolve().parents[1] / 'portbw.py'
with patch.object(Path, 'read_text', return_value='test-boot'):
    portbw = runpy.run_path(str(SOURCE))


class DefaultLimitTests(unittest.TestCase):
    def test_cli_defaults_and_custom(self):
        def parse(*flags):
            args = portbw['parser']().parse_args(['auto','set','42001',*flags])
            portbw['auto_parameters'](args)
            return tuple(getattr(args,k) for k in portbw['AUTO_DEFAULTS'])
        self.assertEqual(parse('--defaults'),(50000000,50000000,8000,60,20000000,20000000,120,0))
        custom = ['--up','40','--down','45','--auto-up','15','--auto-down','20',
                  '--trigger','75','--after','30s','--hold','2m']
        self.assertEqual(parse(*custom),(40000000,45000000,7500,30,15000000,20000000,120,0))
        self.assertEqual(parse(*custom,'--cooldown','30s')[-1],30)
        for flags in [[],['--defaults','--up','20'],custom[:-2]]:
            with self.assertRaises(portbw['Error']):parse(*flags)


class SaturationTest(unittest.TestCase):
    def test_repeated_short_dips_are_included_in_the_average(self):
        window = portbw['Saturation'](60)
        for second in range(60):
            # Seven 1-second dips would leave fewer than 60 qualifying seconds
            # under the previous per-sample rule, even over its 66-second window.
            speed = 25 if second % 9 == 4 else 40
            duration, mean, ready = window.add(second, second + 1, speed, True, 40)
            self.assertEqual(ready, second == 59)
        self.assertEqual(duration, 60)
        self.assertEqual(mean, 38.25)

    def test_low_speed_cannot_trigger_with_queue_pressure(self):
        window = portbw['Saturation'](60)
        for second in range(80):
            _, _, ready = window.add(second, second + 1, 35.2, True, 40)
            self.assertFalse(ready)

    def test_a_few_pressure_samples_do_not_make_a_full_window(self):
        window = portbw['Saturation'](60)
        for second in range(80):
            pressure = second % 3 != 0
            _, _, ready = window.add(second, second + 1, 40, pressure, 40)
            self.assertFalse(ready)

    def test_idle_gap_resets_the_window(self):
        window = portbw['Saturation'](8)
        for second in range(7):
            window.add(second, second + 1, 40, True, 40)
        for second in range(7, 11):
            window.add(second, second + 1, 0, False, 40)
        self.assertEqual(window.add(11, 12, 40, True, 40), (1, 40, False))


class KernelVerificationTest(unittest.TestCase):
    def test_low_rate_and_rounded_high_rate(self):
        for rate, burst in ((1_000, 2048), (2_500_000_000, 312480), (100_000_000_000, 12499200)):
            with self.subTest(rate=rate):
                qdisc = {'kind': 'tbf', 'handle': '1:',
                         'options': {'rate': rate // 8, 'burst': burst, 'lat': 160000}}
                self.assertTrue(portbw['matches_shape'](qdisc, rate))
                qdisc['options']['rate'] += 1
                self.assertFalse(portbw['matches_shape'](qdisc, rate))

    def test_earlier_filters_are_checked_only_for_overlapping_traffic(self):
        overlaps = portbw['overlaps_earlier_filter']
        row = {'kind': 'flower', 'protocol': 'ip', 'pref': 10,
               'options': {'keys': {'ip_proto': 'tcp', 'src_port': 40001}}}
        self.assertTrue(overlaps(row, '40001', 'down'))
        self.assertFalse(overlaps(row, '40002', 'down'))
        row['pref'] = 200
        self.assertFalse(overlaps(row, '40001', 'down'))
        wildcard = {'kind': 'bpf', 'protocol': 'all', 'pref': 10, 'options': {}}
        self.assertTrue(overlaps(wildcard, '40001', 'down'))

    def test_flower_port_ranges_match_only_within_the_inclusive_range(self):
        overlaps = portbw['overlaps_earlier_filter']
        for field, direction in (('src_port', 'down'), ('dst_port', 'up')):
            with self.subTest(direction=direction):
                row = {'kind': 'flower', 'protocol': 'ip', 'pref': 10, 'options': {
                    'keys': {'ip_proto': 'tcp', field: {'start': 40640, 'end': 40649}}}}
                for port, blocked in ((40639, False), (40640, True), (40645, True),
                                      (40649, True), (40650, False)):
                    self.assertEqual(overlaps(row, str(port), direction), blocked)
                row['options']['keys'][field] = {'start': 40640}
                self.assertTrue(overlaps(row, '40650', direction))

    def test_single_unconditional_continue_leaves_later_filters_reachable(self):
        overlaps = portbw['overlaps_earlier_filter']
        action = {'kind': 'gact', 'control_action': {'type': 'continue'}, 'prob': {'random_type': 'none'}}
        row = {'kind': 'matchall', 'protocol': 'all', 'pref': 10, 'options': {'actions': [action]}}
        self.assertFalse(overlaps(row, '40001', 'down'))
        action['prob']['random_type'] = 'netrand'
        self.assertTrue(overlaps(row, '40001', 'down'))
        action['control_action']['type'] = 'pass'
        self.assertTrue(overlaps(row, '40001', 'down'))


class InterruptedDeletionTest(unittest.TestCase):
    def test_record_is_removed_only_after_both_directions_are_clean(self):
        for fail_down in (False, True):
            with self.subTest(fail_down=fail_down):
                port = '40001'
                conf = {'iface': 'test', 'ports': {port: portbw['policy_data']({'up': 0, 'down': 0})}}
                info = {}
                kernel = Mock()
                kernel.healthy.return_value = False
                if fail_down:
                    kernel.configure.side_effect = [None, portbw['Error']('cleanup failed')]
                save_state = Mock()
                with patch.dict(portbw['Watcher'].run.__globals__, {
                    'Kernel': Mock(return_value=kernel),
                    'qdiscs': lambda: [],
                    'clock': lambda: 1,
                    'save': save_state,
                    'save_runtime': Mock(),
                }), redirect_stderr(io.StringIO()):
                    portbw['Watcher']().run(conf, info)
                self.assertEqual(kernel.configure.call_count, 2)
                self.assertEqual(port in conf['ports'], fail_down)
                self.assertEqual(port in info, fail_down)
                self.assertEqual(save_state.call_count, int(not fail_down))


class PolicyOwnerTest(unittest.TestCase):
    def test_changes_preserve_owner_and_reject_an_independent_policy(self):
        execute = portbw["execute"]
        owner = "a"*32
        port = "40001"
        operations = (("set", port, "12", "12"), ("up", port, "12"), ("down", port, "12"),
                      ("auto", "set", port, "--up", "12", "--down", "12", "--auto-up", "6", "--auto-down", "6",
                       "--trigger", "95", "--after", "4s", "--hold", "6s"),
                      ("auto", "off", port))
        for operation in operations:
            for previous in (None, owner, "-", "b"*32):
                if operation[:2] == ("auto", "off") and previous is None:
                    continue
                with self.subTest(operation=operation, previous=previous):
                    ports = {}
                    if previous is not None:
                        policy = portbw["policy_data"]({"up": 1000000, "down": 1000000})
                        if previous != "-":
                            policy["owner"] = previous
                        ports[port] = policy
                    config = {"ports": ports}
                    change = Mock()
                    edit = Mock()
                    args = portbw["parser"]().parse_args(operation)
                    with patch.dict(os.environ, {"JIESHU_RULE_OWNER": owner}), patch.dict(execute.__globals__, {
                        "locked": nullcontext, "settings": lambda: config, "change_port": change, "edit_direction": edit,
                    }):
                        if previous in (None, owner):
                            self.assertEqual(execute(args), 0)
                            if previous and operation[0] in ("up", "down"):
                                edit.assert_called_once_with(config, port, operation[0], 12000000)
                            else:
                                self.assertEqual(change.call_args.args[2]["owner"], owner)
                        else:
                            with self.assertRaisesRegex(portbw["Error"], "独立限速或其他节点"):
                                execute(args)
                            change.assert_not_called()


class DirectionEditTest(unittest.TestCase):
    def setUp(self):
        self.edit = portbw["edit_direction"]
        self.policy = portbw["policy_data"]({"up":40, "down":50}, {
            "limit":{"up":10,"down":15}, "trigger_bp":9500, "after":8, "hold":30, "cooldown":60})
        self.policy["owner"] = "a"*32
        self.config = {"iface":"test", "ports":{"41000":self.policy}}
        self.info = {}
        self.states = portbw["status_for"](self.info, "41000", self.policy)
        self.states["down"].update(seconds=5, phase="monitor")
        self.kernel = Mock()
        self.save = Mock()
        self.runtime = Mock()
        ctx = patch.dict(self.edit.__globals__, Kernel=lambda *a, **kw:self.kernel,
                         save=self.save, save_runtime=self.runtime, runtime=lambda:self.info)
        ctx.start()
        self.addCleanup(ctx.stop)

    def test_preserves_deadlines_parameters_and_other_stream(self):
        for phase in ("monitor", "hold", "cooldown"):
            self.states["up"].update(seconds=4, phase=phase, until=200)
            self.edit(self.config, "41000", "up", 60)
            new = self.config["ports"]["41000"]
            self.assertEqual(new, dict(self.policy, base={"up":60, "down":50}))
            self.assertEqual(self.states["down"], {"phase":"monitor","seconds":5})
            self.assertEqual(self.states["up"]["until"], 200)
            self.assertEqual(self.states["up"]["seconds"], 0)
            self.assertEqual(self.kernel.configure.call_args.args[2], 10 if phase=="hold" else 60)
            self.config["ports"]["41000"] = self.policy

    def test_unchanged_and_illegal_do_not_write(self):
        self.edit(self.config, "41000", "up", 40)
        for value in (0, 5, 10):
            with self.assertRaises(portbw["Error"]):
                self.edit(self.config, "41000", "up", value)
        self.save.assert_not_called()
        self.kernel.configure.assert_not_called()
        self.runtime.assert_not_called()

    def test_restore_policy_status_and_kernel_after_failure(self):
        self.states["up"].update(seconds=4)
        self.save.side_effect = [OSError("fsync"), None]
        with self.assertRaises(OSError):
            self.edit(self.config, "41000", "up", 60)
        self.assertEqual(self.config["ports"]["41000"], self.policy)
        self.assertEqual(self.runtime.call_args.args[0]["41000"]["dirs"]["up"], {"seconds":4})
        self.assertEqual([c.args[2] for c in self.kernel.configure.call_args_list], [60, 40])


class RateTransitionTest(unittest.TestCase):
    def test_reduced_rate_is_applied_with_the_previous_queue_capacity(self):
        policy = portbw['policy_data']({'up': 40_000_000, 'down': 40_000_000},
                                       {'limit': {'up': 18_000_000, 'down': 18_000_000}})
        status = {'phase': 'hold', 'queue_settle_until': 4}
        self.assertEqual(portbw['target'](policy, 'down', status), 18_000_000)
        self.assertEqual(portbw['shaping_latency'](policy, 'down', status), 355555)
        policy['auto']['limit']['down'] = 1_000_000
        self.assertEqual(portbw['shaping_latency'](policy, 'down', status), 400000)
        status.pop('queue_settle_until')
        self.assertEqual(portbw['shaping_latency'](policy, 'down', status), 160000)

    def test_queue_returns_to_normal_when_drained_or_grace_expires(self):
        for now, backlog in ((4, 1000), (9, 900000)):
            with self.subTest(now=now, backlog=backlog):
                port = '40001'
                policy = portbw['policy_data']({'up': 40_000_000, 'down': 40_000_000},
                    {'limit': {'up': 18_000_000, 'down': 18_000_000}})
                conf = {'iface': 'test', 'ports': {port: policy}}
                info = {}
                state = portbw['status_for'](info, port, policy)['down']
                state.update(phase='hold', until=60, queue_settle_until=4)
                kernel = Mock()
                kernel.healthy.return_value = False
                with patch.dict(portbw['Watcher'].run.__globals__, {
                    'Kernel': Mock(return_value=kernel), 'clock': lambda: now,
                    'qdiscs': lambda: [{'root': True, 'dev': 'pbwtd40001', 'backlog': backlog}],
                    'save_runtime': Mock(),
                }):
                    portbw['Watcher']().run(conf, info)
                self.assertNotIn('queue_settle_until', state)
                kernel.configure.assert_any_call(port, 'down', 18_000_000, 160000)


if __name__ == '__main__':
    unittest.main()
