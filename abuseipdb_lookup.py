#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
任意のIPアドレスをAbuseIPDBで問い合わせ、結果をタブ区切りで1行ずつ出力する軽量CLI。

blockset.pyが管理するufwブロックリストとは無関係に、呼び出し元が渡した任意の
IPリストを問い合わせられる。主な用途はlogwatchのカスタムサービス
（mail_security/web_security、Perl）からのshell out。

使い方: abuseipdb_lookup.py IP1 [IP2 ...]

出力（1行1IP、タブ区切り、入力順、標準出力）:
  成功時: IP<TAB>OK<TAB>score<TAB>country<TAB>total_reports
  失敗時: IP<TAB>ERROR<TAB>理由
    理由の種類: no_api_key（APIキー未設定・読み取り不可） /
                rate_limited（無料枠の日次上限に到達、429） /
                http_NNN（その他のAPIエラー） / network_error（通信エラー）

呼び出し元（logwatchのレポート生成）を止めたくないため、APIキーが無い・
レート制限に達した等の場合でも例外を投げず、該当IPをERROR行として出力し
終了コード0で終わる。1件レート制限(429)を検出した以降は、残りのIPも
問い合わせを試みずrate_limitedとして即座に返す（無駄なAPI呼び出しをしない）。

APIキー・キャッシュはabuseipdb_check.pyと共用（DEFAULT_KEY_FILE / DEFAULT_CACHE_FILE、
/var/cache/blockset/abuseipdb_cache.json）。キャッシュが新しければAPIを呼ばず
キャッシュ流用する点も共通（--cache-days既定7日）。
"""

import os
import re
import sys
import time
import argparse
from datetime import datetime, timezone

import requests

from abuseipdb_check import (
    load_cache,
    save_cache,
    is_fresh,
    query_entry,
    ipv4adrset,
    DEFAULT_KEY_FILE,
    DEFAULT_CACHE_FILE,
)


def load_api_key_soft(key_file):
    """abuseipdb_check.load_api_key()はキー不在時にsys.exitするが、
    このツールは呼び出し元のレポート生成自体を止めたくないため、
    キー不在は('no_api_key'を示す)エラー扱いにするだけのソフト版。"""
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if key:
        return key.strip(), None
    try:
        with open(key_file, "r", encoding="utf-8") as fh:
            key = fh.readline().strip()
        if key:
            return key, None
    except (FileNotFoundError, PermissionError):
        pass
    return None, "no_api_key"


def main():
    parser = argparse.ArgumentParser(description="任意のIPをAbuseIPDBで問い合わせ、タブ区切りで出力する")
    parser.add_argument("ips", nargs="+", help="問い合わせるIPアドレス（複数可）")
    parser.add_argument("--key-file", default=DEFAULT_KEY_FILE)
    parser.add_argument("--cache-file", default=DEFAULT_CACHE_FILE)
    parser.add_argument("--cache-days", type=int, default=7)
    parser.add_argument("--max-age-days", type=int, default=90)
    parser.add_argument("--sleep", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    api_key, key_err = load_api_key_soft(args.key_file)
    cache = load_cache(args.cache_file)
    session = requests.Session()
    rate_limited = False

    for raw_ip in args.ips:
        # 呼び出し元（Perl側）は正規表現で抽出したIPしか渡さない想定だが、
        # 万一不正な形式が来てもここで1件エラーにするだけで残りの処理は続ける
        # （ここで例外を投げると後続のIPが軒並み未処理になってしまうため）。
        if not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', raw_ip):
            print("%s\tERROR\tinvalid_ip" % raw_ip)
            continue
        entry = ipv4adrset(raw_ip)
        key = str(entry)
        cached = cache.get(key)

        if cached and is_fresh(cached, args.cache_days):
            print("%s\tOK\t%d\t%s\t%d" % (key, cached["score"], cached["country"], cached["total_reports"]))
            continue

        if key_err:
            print("%s\tERROR\t%s" % (key, key_err))
            continue

        if rate_limited:
            print("%s\tERROR\trate_limited" % key)
            continue

        try:
            info = query_entry(session, api_key, entry, args.max_age_days, args.timeout)
        except requests.exceptions.HTTPError as e:
            code = e.response.status_code if e.response is not None else 0
            if code == 429:
                rate_limited = True
                print("%s\tERROR\trate_limited" % key)
            else:
                print("%s\tERROR\thttp_%s" % (key, code))
            continue
        except requests.exceptions.RequestException:
            print("%s\tERROR\tnetwork_error" % key)
            continue

        info["checked_at"] = datetime.now(timezone.utc).isoformat()
        cache[key] = info
        save_cache(args.cache_file, cache)
        print("%s\tOK\t%d\t%s\t%d" % (key, info["score"], info["country"], info["total_reports"]))
        time.sleep(args.sleep)


if __name__ == "__main__":
    main()
