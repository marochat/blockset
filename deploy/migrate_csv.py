#!/usr/bin/python3
"""旧正本 blocklist.txt から blocklist.csv を作る（初回の移行用）。
登録日は、エントリを確認できる最も古い before.rules バックアップの日付、無ければ --today。
使い方: migrate_csv.py --txt T --out O --today YYYY-MM-DD --rules YYYY-MM-DD=FILE ... --log FILE ..."""
import sys, os, re, argparse
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import blockset2 as b
p = argparse.ArgumentParser()
p.add_argument('--txt', required=True); p.add_argument('--out', required=True)
p.add_argument('--today', required=True)
p.add_argument('--rules', action='append', default=[]); p.add_argument('--log', nargs='*', default=[])
a = p.parse_args()
if os.path.exists(a.out):
    sys.exit('%s は既にあります' % a.out)
seen = []
for r in sorted(a.rules):
    day, path = r.split('=', 1)
    with open(path) as f:
        seen.append((day, {m[1].removesuffix('/32') for l in f
                           if (m := re.match(r'-A ufw-before-input -s (\S+) -j auto-blocklist', l))}))
b.blocklist_file = a.txt
rec = b.read_blocklist_records()
for k in rec:
    rec[k]['added'] = next((d for d, s in seen if k in s), a.today)
last, oldest = b.scan_block_log(a.log)
n = b.merge_last_block(rec, last)
b.blocklist_file = a.out
b.write_blocklist_records(rec)
print('%d件を書き出し、うち%d件に最終ブロック日時あり（ログの最古 %s）' % (len(rec), n, oldest))
