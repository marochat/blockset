"""正本CSV・最終ブロック日時・解除のテスト。本番のipsetに触れないよう、
分離したネットワーク空間でだけ動く: sudo unshare -n python3 -m unittest discover -s tests -v"""
import os, sys, io, gzip, tempfile, unittest, subprocess, threading
from datetime import datetime, timedelta
from unittest import mock
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, R)
import blockset2 as b
if os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    sys.exit('本番のネットワーク空間では実行しません（sudo unshare -n を付ける）')
NOW = datetime.now(b.tz_jst)
def ago(d): return (NOW - timedelta(days=d)).isoformat()
def drop(d, ip, tag='[BLOCKLIST]'): return '%s jagha kernel: %sIN=ens3 OUT= SRC=%s DST=1.1.1.1 LEN=40 \n' % (ago(d), tag, ip)
def members():
    o = subprocess.run([b.ipset_cmd, 'list', 'blocklist'], capture_output=True, text=True, check=True).stdout
    return set(o.split('Members:\n')[1].split())
class T(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); d = self.t.name
        self.addCleanup(self.t.cleanup)
        for k, v in dict(blocklist_file=d+'/bl.csv', blocklist_lock=d+'/lock', ufwlog_default=d+'/ufw.log', ipset_ufw=d+'/before.rules').items():
            q = mock.patch.object(b, k, v); q.start(); self.addCleanup(q.stop)
        open(b.ipset_ufw, 'w').close()
        # 9.9.9.9: 一度も来ていない古い登録 / 8.8.8.0/24: 古いが昨日DROP / 7.7.7.7: 新しい登録
        # 6.6.6.6: 40日前が最後 / 5.5.5.5: 日付なし / 4.4.4.4: ログは旧世代(.gz)だけにある
        self.w([('9.9.9.9', ago(50)[:10], ''), ('8.8.8.0/24', ago(50)[:10], ''), ('7.7.7.7', ago(2)[:10], ''),
                ('6.6.6.6', ago(90)[:10], ago(40)), ('5.5.5.5', '', ''), ('4.4.4.4', ago(50)[:10], ago(20))])
        with open(b.ufwlog_default, 'w') as f:
            f.write(drop(1, '8.8.8.77') + drop(3, '8.8.8.5') + drop(1, '9.9.9.9', '[UFW BLOCK] ') + 'broken SRC=9.9.9.9 [BLOCKLIST]\n')
        with gzip.open(b.ufwlog_default+'.2.gz', 'wt') as f: f.write(drop(4, '4.4.4.4', '[UFW DOCKER]'))
    def w(self, rows):
        with open(b.blocklist_file, 'w') as f: f.write('cidr,added,last_block\n' + ''.join(','.join(r)+'\n' for r in rows))
    def run_cli(self, *a, answer='n'):
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', ['blockset2.py', *a]), mock.patch('builtins.input', return_value=answer), \
             mock.patch('sys.stdout', out):
            code = 0
            try: b.main()
            except SystemExit as e: code = e.code
        return code, out.getvalue()
    def test_touch(self):
        self.assertEqual(self.run_cli('-t')[0], 0)
        r = b.read_blocklist_records()
        self.assertEqual(r['8.8.8.0/24']['last_block'][:16], ago(1)[:16])
        self.assertEqual(r['4.4.4.4']['last_block'][:16], ago(4)[:16])
        self.assertEqual(r['9.9.9.9']['last_block'], '')      # [UFW BLOCK]と壊れた行は数えない
        self.assertEqual(r['6.6.6.6']['last_block'][:16], ago(40)[:16])
        self.assertEqual(os.stat(b.blocklist_file).st_mode & 0o777, 0o640)
        before = open(b.blocklist_file).read(); self.run_cli('-t')
        self.assertEqual(open(b.blocklist_file).read(), before)
    def test_release_dry_and_no(self):
        before = open(b.blocklist_file).read()
        code, out = self.run_cli('-n', '-y', '30')
        self.assertEqual(code, 0); self.assertEqual(open(b.blocklist_file).read(), before)
        got = [l.split()[0] for l in out.splitlines()[1:]]
        self.assertEqual(got, ['9.9.9.9', '6.6.6.6'])         # 古い順。日付なしは対象外
        self.run_cli('-y'); self.assertEqual(len(b.read_blocklist_records()), 6)
    def test_release_yes_and_cap(self):
        self.run_cli('-y', '30', '-m', '1', answer='y')
        r = b.read_blocklist_records()
        self.assertNotIn('9.9.9.9', r); self.assertIn('6.6.6.6', r)
        self.assertEqual(members(), set(r))
    def test_no_log_aborts(self):
        for f in os.listdir(self.t.name):
            if f.startswith('ufw.log'): os.remove(os.path.join(self.t.name, f))
        self.assertEqual(self.run_cli('-y', '1', answer='y')[0], 1)
        self.assertEqual(len(b.read_blocklist_records()), 6)
    def test_half_guard(self):
        self.w([('9.9.9.%d' % i, ago(50)[:10], '') for i in range(4)] + [('8.8.8.0/24', ago(50)[:10], '')])
        self.assertEqual(self.run_cli('-y', '30', answer='y')[0], 1)
        self.assertEqual(len(b.read_blocklist_records()), 5)
    def test_add_remove_keep_dates(self):
        self.run_cli('-t'); before = b.read_blocklist_records()
        self.run_cli('-u', '-a', '192.0.2.1'); r = b.read_blocklist_records()
        self.assertEqual(r.pop('192.0.2.1'), {'added': NOW.date().isoformat(), 'last_block': ''})
        self.assertEqual(r, before); self.assertIn('192.0.2.1', members())
        self.run_cli('-r', '192.0.2.1'); self.assertEqual(b.read_blocklist_records(), before)
        self.assertEqual(members(), set(before))
        self.assertEqual(self.run_cli('-k', '8.8.8.9')[0], 0)
    def test_concurrent_update_not_lost(self):
        base = list(b.read_blocklist_records())
        b.touch_blocklist()                                   # base取得後に-tが割り込む
        b.set_blocklist_ufw(base + ['192.0.2.9'], base)       # 別プロセスの追加
        b.set_blocklist_ufw(base + ['192.0.2.1'], base)
        r = b.read_blocklist_records()
        self.assertIn('192.0.2.9', r); self.assertIn('192.0.2.1', r); self.assertTrue(r['8.8.8.0/24']['last_block'])
    def test_lock_waits(self):
        th = threading.Thread(target=b.touch_blocklist)
        with b.blocklist_locked():
            th.start(); th.join(0.5); self.assertTrue(th.is_alive())
        th.join(5); self.assertFalse(th.is_alive())
    def test_gap_warning(self):
        self.w([('8.8.8.0/24', ago(90)[:10], ago(30))])
        with self.assertLogs(b.logger, 'WARNING') as c: b.touch_blocklist()
        self.assertIn('反映できていません', c.output[0])
    def test_before_init_and_logwatch(self):
        src = open(R+'/deploy/before.init').read()
        old = self.t.name+'/bl.txt'
        with open(old, 'w') as f: f.write('9.9.9.9\n8.8.8.0/24\n')
        init = self.t.name+'/before.init'
        with open(init, 'w') as f: f.write(src.replace('/etc/ufw/blocklist.csv', b.blocklist_file).replace('/etc/ufw/blocklist.txt', old))
        self.assertNotIn('/etc/ufw/', '\n'.join(l for l in open(init).read().splitlines() if not l.startswith('#')))
        subprocess.run(['sh', init, 'start'], check=True)
        self.assertEqual(members(), set(b.read_blocklist_records()))
        e = dict(os.environ, ufw_effectiveness_blocklist=b.blocklist_file)
        o = subprocess.run(['perl', R+'/deploy/ufw_effectiveness'], input='', env=e, capture_output=True, text=True, check=True).stdout
        self.assertIn('合計 6 件（個別IP: 5件、CIDRレンジ: 1件）', o)
        os.remove(b.blocklist_file)                           # CSVが無ければ旧形式を読む
        subprocess.run(['sh', init, 'start'], check=True)
        self.assertEqual(members(), {'9.9.9.9', '8.8.8.0/24'})
if __name__ == '__main__': unittest.main()
