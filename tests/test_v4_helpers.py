#!/usr/bin/env python3
"""Mock tests of Python modules embedded in the actual V4 installer."""
import importlib.util
import io
import json
from pathlib import Path
import re
import runpy
import tempfile
from contextlib import redirect_stdout
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

INSTALLER = Path(__file__).resolve().parents[1] / 'vless.sh'


def extract(heredoc, name):
    source = INSTALLER.read_text(encoding='utf-8')
    pattern = (r"cat >'/usr/local/lib/vless-reality/" + re.escape(name) +
               r"' <<'" + re.escape(heredoc) + r"'\n(.*?)\n" + re.escape(heredoc))
    match = re.search(pattern, source, re.S)
    if not match:
        raise AssertionError('missing embedded helper: ' + name)
    compile(match.group(1), name, 'exec')
    return match.group(1) + '\n'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class V4HelperTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name, marker in [('quota-query.py', '__VR_QUOTA_QUERY_PY__'),
                             ('watchdog-batch.py', '__VR_WD_BATCH_PY__')]:
            (self.root / name).write_text(extract(marker, name))
        self.q = load(self.root / 'quota-query.py', 'vrq_test')
        self.w = load(self.root / 'watchdog-batch.py', 'vrw_test')
        self.port = '51888'

    def snap(self, used=10, count_guard=True):
        p = self.port
        rules = {'pq_input': [{'comment': 'vr-pq-drop-in-' + p}],
                 'pq_output': [{'comment': 'vr-pq-drop-out-' + p}]}
        if count_guard:
            for direction, chain in (('in', 'pq_input'), ('out', 'pq_output')):
                rules[chain].append({'comment': 'vr-pq-count-' + direction + '-' + p})
        return ({'vr_pq_in_' + p: {'bytes': 7},
                 'vr_pq_out_' + p: {'bytes': 0}},
                {'vr_pq_q_' + p: {'used': used}}, rules)

    def test_active_and_exhausted(self):
        self.assertEqual(self.q.state(self.port, 100, 0, self.snap()), 'active')
        self.assertEqual(self.q.state(self.port, 100, 90, self.snap()), 'exhausted')

    def test_missing_guard_falls_back(self):
        with self.assertRaises(ValueError):
            self.q.state(self.port, 100, 0, self.snap(count_guard=False))

    def test_snapshot_disagreement_falls_back(self):
        with patch.object(self.q, 'snapshot', side_effect=[self.snap(), self.snap(used=100)]):
            with self.assertRaises(ValueError):
                self.q.checked_state(self.port, 100, 0)

    def test_invalid_or_incomplete_usage_falls_back(self):
        snap = self.snap()
        del snap[0]['vr_pq_in_' + self.port]
        with self.assertRaises(ValueError):
            self.q.state(self.port, 100, 0, snap)
        with self.assertRaises(ValueError):
            self.q.uint(True)

    def test_menu_distinguishes_saved_exhaustion_from_missing_drop_rule(self):
        views = runpy.run_path(str(INSTALLER.with_name('jieshu-views.py')))
        menu = runpy.run_path(str(INSTALLER.with_name('jieshu-menu.py')))
        total = 50 * 1024**3
        quota = dict(ORIGINAL_LIMIT_BYTES=str(total), SAVED_USED_BYTES=str(total), LIMIT_BYTES='0')
        records = [('node-' + p, False, p, {'LANDING': 'nat', 'EXPIRE_EPOCH': '1900000000'}, quota)
                   for p in ('40021', '40022')]
        table = dict(family='inet', table='vr_pq')
        rules = [dict(table=dict(family='inet', name='vr_pq'))]
        for chain in ('pq_input', 'pq_output'):
            rules.append(dict(chain=dict(table, name=chain)))
        for p, direction, chain in (('40021', 'in', 'pq_input'), ('40021', 'out', 'pq_output'),
                                    ('40022', 'in', 'pq_input')):
            rules.append(dict(rule=dict(table, chain=chain, comment=f'vr-pq-drop-{direction}-{p}')))
        rules += [dict(rule=dict(table='vr_iplimit', comment=f'vr-il-family-{p}')) for _, _, p, _, _ in records]
        native_ports = []

        def run(command, *args, **kwargs):
            if command == 'nft':
                return json.dumps({'nftables': rules})
            if command == 'systemctl':
                return '\n'.join(f'{tag}.service loaded active running' for tag, *_ in records)
            if command == 'ss':
                return '\n'.join(f'LISTEN 0 4096 0.0.0.0:{p} 0.0.0.0:*' for _, _, p, _, _ in records)
            if command == 'bash':
                self.assertIn('vr_pq_snapshot "$1"', args[1])
                p = args[-1]
                native_ports.append(p)
                state = {'40021': 'exhausted', '40022': 'stale'}[p]
                return SimpleNamespace(stdout=f'{state}|{total}|{total}|0\n', returncode=0)
            self.fail(f'unexpected query: {command}')

        api = SimpleNamespace(run=run, installed=lambda name: name == 'vless', fields=lambda _: {}, Failure=RuntimeError)
        with patch.dict(views['snapshot'].__globals__, {'VLESS_QUERY': self.root / 'quota-query.py',
                                                        'vless_records': lambda _: records}), \
                patch.object(views['time'], 'time', return_value=1800000000):
            now, nodes = views['snapshot'](api, check_wg=False)
        self.assertEqual(native_ports, ['40021', '40022'])
        exhausted, broken = nodes
        self.assertEqual((exhausted['used'], exhausted['left'], exhausted['guard']), (total, 0, '正常'))
        self.assertEqual((broken['used'], broken['left'], broken['guard']), (None, None, '防护异常'))
        output = io.StringIO()
        draw = Mock()
        with redirect_stdout(output), patch('builtins.input', side_effect=['f', '3', 'f', '4', '0']):
            views['render']([exhausted])
            menu['overview'](api, None, dict(views, snapshot=lambda _: (now, nodes), render=draw))
        for value in ('用尽', '50.00 GiB', '0 B', '100.00%'):
            self.assertIn(value, output.getvalue())
        self.assertEqual([call.args[0] for call in draw.call_args_list], [nodes, [exhausted], [broken]])

    def test_batch_requires_matching_ip_guards(self):
        qdir, idir = self.root / 'quota', self.root / 'iplimit'
        qdir.mkdir()
        idir.mkdir()
        (qdir / (self.port + '.env')).write_text(
            'ORIGINAL_LIMIT_BYTES=100\nSAVED_USED_BYTES=0\nREBUILD_PENDING=0\n')
        (idir / (self.port + '.env')).write_text('IP_VERSION=4\n')
        expected = {'vr-il-' + part + '-' + self.port
                    for part in ('refresh', 'claim', 'drop', 'family')}
        with patch.object(self.q, 'snapshot', return_value=self.snap()):
            result = self.w.batch(quota_dir=qdir, ip_dir=idir, quota_mod=self.q,
                ip_table_reader=lambda: ({'vr_il4_' + self.port}, expected))
        self.assertIn('Q|' + self.port + '|100|0|0|active', result)
        self.assertIn('I|' + self.port + '|4|active', result)
        with patch.object(self.q, 'snapshot', return_value=self.snap()):
            result = self.w.batch(quota_dir=qdir, ip_dir=idir, quota_mod=self.q,
                ip_table_reader=lambda: ({'vr_il4_' + self.port}, set()))
        self.assertNotIn('I|' + self.port, result)

    def test_pending_rebuild_not_cached(self):
        qdir, idir = self.root / 'quota', self.root / 'iplimit'
        qdir.mkdir()
        idir.mkdir()
        (qdir / (self.port + '.env')).write_text(
            'ORIGINAL_LIMIT_BYTES=100\nSAVED_USED_BYTES=0\nREBUILD_PENDING=1\n')
        with patch.object(self.q, 'snapshot', return_value=self.snap()):
            result = self.w.batch(quota_dir=qdir, ip_dir=idir, quota_mod=self.q,
                ip_table_reader=lambda: (set(), set()))
        self.assertEqual(result, '')


if __name__ == '__main__':
    unittest.main()
