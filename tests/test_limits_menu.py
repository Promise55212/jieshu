"""Exercise both menus against their packaged CLI and existing policies."""
import runpy
from pathlib import Path
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
menu = runpy.run_path(str(root / ('hy2-menu.py' if (root/'hy2-menu.py').exists() else 'jieshu-menu.py')))
bw = runpy.run_path(str(root/'portbw.py'))
helper = runpy.run_path(str(root/'jieshu-portstate.py'))


class LimitMenus(unittest.TestCase):
    def test_menu_defaults_are_the_cli_defaults(self):
        with patch('builtins.input', side_effect=['1']):
            opts = menu['auto_limit_options'](None)
        args = bw['parser']().parse_args(['auto','set','46521',*menu['auto_limit_args'](opts)])
        self.assertEqual({k:getattr(args,k) for k in bw['AUTO_DEFAULTS']},bw['AUTO_DEFAULTS'])

    def test_batch_skips_conflicts_and_preserves_custom_by_default(self):
        nodes = [dict(kind='socks5',instance='a'*32,port=str(p)) for p in range(40000,40004)]
        before = {'40001':dict(owner='a'*32),'40002':dict(base={}), '40003':dict(owner='')}
        for mode,end in [('0',0),('1',1),('2',2)]:
            with patch('builtins.input',return_value=mode):
                selected = menu['select_batch_targets'](nodes,before,helper['policy_owner'])
            self.assertEqual(selected,nodes[:end])

    def test_connection_edit_preserves_other_parameters(self):
        with patch('builtins.input',side_effect=['','300','']):
            result = menu['edit_connections'](None,dict(connections=64,connection_rate=120,maxconn=128))
        self.assertEqual(result,dict(connections=64,connection_rate=300,maxconn=128))
