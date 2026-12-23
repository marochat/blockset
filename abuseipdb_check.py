#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
blockset2.py が管理するブロックリスト（正本 /etc/ufw/blocklist.txt。
2026-12-23 までは /etc/ufw/before.rules の blacklist-ipset区間）の各エントリについて、AbuseIPDB で悪質度を確認し、
スコア降順の一覧をコンソールに表示する。

- BAN/解除など blocklist 自体の変更は一切行わない。
  あくまで「Abuseリストとの目視突き合わせ」作業を助けるための情報表示ツール。
- 単体IP（/32）        : /api/v2/check
- /24〜/31 のCIDR      : /api/v2/check-block（レンジ内の被報告IPを集約）
- /24 より広いCIDR     : ネットワークアドレスのみを /api/v2/check で代表チェック
  （check-block はIPv4で /24 までしか受け付けないため）
- 結果は /var/cache/blockset/abuseipdb_cache.json にキャッシュし、
  --cache-days（既定7日）以内に確認済みのエントリはAPIを呼ばずキャッシュを再利用する
  （無料枠1日1000回の節約と、変わらないブロックリストへの無駄打ち防止のため）

APIキーは以下の優先順で読む（このスクリプト・リポジトリには絶対にキーを書かないこと。
このリポジトリは公開(public)なので注意）：
  1. 環境変数 ABUSEIPDB_API_KEY
  2. --key-file で指定したファイル（既定 /etc/blockset/abuseipdb_apikey）
     1行目にキーのみを書いたテキストファイル。例:
       sudo install -d -m 700 /etc/blockset
       sudo sh -c 'echo "xxxxxxxx..." > /etc/blockset/abuseipdb_apikey'
       sudo chmod 600 /etc/blockset/abuseipdb_apikey
"""

import sys
import os
import re
import json
import time
import argparse
from datetime import datetime, timezone

import requests
from tqdm import tqdm

# 2026-12-23: ブロックリストを ipset に移行したため、旧 blockset.py ではなく
# blockset2.py の関数を使う（正本 /etc/ufw/blocklist.txt を読む）
from blockset2 import get_blocklist_ufw, get_whitelist_ufw, ipv4adrset

API_BASE = "https://api.abuseipdb.com/api/v2"
DEFAULT_KEY_FILE = "/etc/blockset/abuseipdb_apikey"
DEFAULT_CACHE_FILE = "/var/cache/blockset/abuseipdb_cache.json"
# check-block は無料枠(non-subscriber)だと maxAgeInDays が30日までしか通らない
# （30日超を指定すると "Must be subscribed to search beyond 30 days" で402が返る。実機確認済み）。
# 単体IPの /check エンドポイントにはこの制限はない。
FREE_TIER_CHECK_BLOCK_MAX_AGE = 30


def load_api_key(key_file):
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if key:
        return key.strip()
    try:
        with open(key_file, "r", encoding="utf-8") as fh:
            key = fh.readline().strip()
        if key:
            return key
    except FileNotFoundError:
        pass
    except PermissionError:
        sys.exit(
            "APIキーファイル %s の読み取り権限がありません（sudoで実行してください）" % key_file
        )
    sys.exit(
        "AbuseIPDBのAPIキーが見つかりません。\n"
        "  環境変数 ABUSEIPDB_API_KEY を設定するか、\n"
        "  %s にキーのみを書いたファイルを用意してください（chmod 600推奨）。\n"
        "  キーは https://www.abuseipdb.com/ の無料アカウントで取得できます。"
        % key_file
    )


def load_cache(cache_file):
    try:
        with open(cache_file, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_cache(cache_file, cache):
    os.makedirs(os.path.dirname(cache_file), exist_ok=True)
    tmp = cache_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cache, fh, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, cache_file)


def is_fresh(entry, cache_days):
    checked_at = entry.get("checked_at")
    if not checked_at:
        return False
    try:
        dt = datetime.fromisoformat(checked_at)
    except ValueError:
        return False
    age_days = (datetime.now(timezone.utc) - dt).total_seconds() / 86400
    return age_days <= cache_days


def api_check_single(session, api_key, ip, max_age_days, timeout):
    resp = session.get(
        API_BASE + "/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": max_age_days},
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json()["data"]
    return {
        "score": data.get("abuseConfidenceScore", 0),
        "country": data.get("countryCode") or "-",
        "isp": data.get("isp") or "-",
        "total_reports": data.get("totalReports", 0),
        "last_reported": data.get("lastReportedAt") or "-",
        "note": "",
    }


def api_check_block(session, api_key, cidr, max_age_days, timeout):
    effective_age = min(max_age_days, FREE_TIER_CHECK_BLOCK_MAX_AGE)
    resp = session.get(
        API_BASE + "/check-block",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"network": cidr, "maxAgeInDays": effective_age},
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json()["data"]
    reported = data.get("reportedAddress", [])
    age_note = "" if effective_age == max_age_days else "（無料枠のため直近%d日のみ集計）" % effective_age
    if not reported:
        return {
            "score": 0,
            "country": "-",
            "isp": "-",
            "total_reports": 0,
            "last_reported": "-",
            "note": "レンジ内に被報告IPなし" + age_note,
        }
    worst = max(reported, key=lambda a: a.get("abuseConfidenceScore", 0))
    total_reports = sum(a.get("numReports", 0) for a in reported)
    last_reported = max(
        (a.get("mostRecentReport") for a in reported if a.get("mostRecentReport")),
        default="-",
    )
    return {
        "score": worst.get("abuseConfidenceScore", 0),
        "country": worst.get("countryCode") or "-",
        "isp": "-",
        "total_reports": total_reports,
        "last_reported": last_reported,
        "note": "レンジ内 %d/%d件が被報告（最悪値=%s を表示）%s"
        % (len(reported), data.get("numPossibleHosts", "?"), worst.get("ipAddress"), age_note),
    }


def query_entry(session, api_key, entry, max_age_days, timeout):
    """entry: ipv4adrset。/32は単体check、/24-/31はcheck-block、
    それより広いレンジはネットワークアドレスのみ代表check。"""
    s = str(entry)
    if entry.msk == 32:
        return api_check_single(session, api_key, s, max_age_days, timeout)
    if entry.msk >= 24:
        return api_check_block(session, api_key, s, max_age_days, timeout)
    # /24より広いレンジ：check-block API の上限(/24)を超えるため代表チェックに切替
    network_ip = ".".join(map(str, entry.ips))
    result = api_check_single(session, api_key, network_ip, max_age_days, timeout)
    result["note"] = "広域レンジ(/%d) — ネットワークアドレス(%s)のみの代表チェック" % (
        entry.msk,
        network_ip,
    )
    return result


def persist_entry(cache_file, key, info):
    """1件分の結果をディスク上のキャッシュファイルへマージ保存する。
    check_entries()に渡された in-memory の cache dict をそのまま丸ごと
    save_cache()していた旧実装は、--no-cache（inメモリのcacheを空dictで
    開始する）の実行中に他プロセスが更新した分や、これまで蓄積されていた
    古いエントリを毎回まるごと上書き消去してしまっていた（--no-cache実行を
    Ctrl+C等で中断すると、その時点までに新規取得した分だけが残り、
    それ以外の既存キャッシュが失われる）。書き込み直前にディスクの最新
    内容を読み直してから1件だけ差分マージすることで、この上書き消去と
    複数プロセス同時実行時の競合を避ける。"""
    disk_cache = load_cache(cache_file)
    disk_cache[key] = info
    save_cache(cache_file, disk_cache)


def check_entries(entries, api_key, cache, cache_file, cache_days, max_age_days, sleep, timeout, max_calls=None, session=None):
    """entries（ipv4adrset互換：.msk/.ips属性と__str__を持つオブジェクト）のリストを
    AbuseIPDBに問い合わせ、(results, calls_made, cache_hits, errors) を返す。
    results は (key, msk, info) のタプルのリスト（キャッシュ流用分も含む）。
    blockset.py向け（全ブロックリスト対象）・blockset2.py向け（-s上位N件の候補のみ）の
    両方から共通ロジックとして呼ばれる。
    進捗はtqdmのプログレスバーで表示する（デフォルトsleep=1秒の直列処理のため、
    件数が多いと無出力のまま数分かかり、動いていないように見えるのを防ぐため）。
    エラー・警告はバーを崩さないようtqdm.write()で出す。"""
    session = session or requests.Session()
    results = []
    calls_made = 0
    cache_hits = 0
    errors = []

    # leave=False：完了後にバーの行を残さずクリアする。バーの残骸が後続のログ出力
    # （呼び出し元のlogger.info等）と混ざって見づらくなるのを防ぐため
    # （2026-09-11、実機での見づらさの指摘を受けて追加）。
    bar = tqdm(entries, unit="件", disable=not sys.stderr.isatty(), leave=False)
    for entry in bar:
        key = str(entry)
        bar.set_description(key)
        cached = cache.get(key)
        if cached and is_fresh(cached, cache_days):
            results.append((key, entry.msk, cached))
            cache_hits += 1
            continue

        if max_calls is not None and calls_made >= max_calls:
            if cached:
                results.append((key, entry.msk, cached))
                cache_hits += 1
            else:
                errors.append("%s : 呼び出し上限のためスキップ（未チェック）" % key)
            continue

        try:
            info = query_entry(session, api_key, entry, max_age_days, timeout)
        except requests.exceptions.HTTPError as e:
            code = e.response.status_code if e.response is not None else "?"
            errors.append("%s : APIエラー(HTTP %s)" % (key, code))
            if code == 429:
                errors.append("レート制限(429)を検出したため以降のチェックを打ち切ります")
                tqdm.write(errors[-2])
                tqdm.write(errors[-1])
                break
            tqdm.write(errors[-1])
            if cached:
                results.append((key, entry.msk, cached))
            continue
        except requests.exceptions.RequestException as e:
            errors.append("%s : 通信エラー(%s)" % (key, e))
            tqdm.write(errors[-1])
            if cached:
                results.append((key, entry.msk, cached))
            continue

        info["checked_at"] = datetime.now(timezone.utc).isoformat()
        cache[key] = info
        results.append((key, entry.msk, info))
        calls_made += 1
        persist_entry(cache_file, key, info)  # 途中失敗・中断してもここまでの分は残す
        time.sleep(sleep)
    bar.close()

    return results, calls_made, cache_hits, errors


def print_table(results, min_score=0):
    """(key, msk, info) タプルのリストをスコア降順の表として表示する。"""
    results = [r for r in results if r[2]["score"] >= min_score]
    results.sort(key=lambda r: r[2]["score"], reverse=True)

    print(
        "%-18s %5s %-4s %-6s %-30s %-10s %s"
        % ("エントリ", "score", "国", "報告数", "ISP", "最終報告", "備考")
    )
    print("-" * 110)
    for key, msk, info in results:
        print(
            "%-18s %5d %-4s %-6d %-30s %-10s %s"
            % (
                key,
                info["score"],
                info["country"],
                info["total_reports"],
                (info["isp"] or "-")[:30],
                (info["last_reported"] or "-")[:10],
                info["note"],
            )
        )
    print("-" * 110)


def main():
    parser = argparse.ArgumentParser(
        description="blockset.pyのufwブロックリストをAbuseIPDBで悪質度チェックし、スコア降順で表示する（判定・変更は行わない）"
    )
    parser.add_argument("--key-file", default=DEFAULT_KEY_FILE, help="APIキーファイル")
    parser.add_argument("--cache-file", default=DEFAULT_CACHE_FILE, help="結果キャッシュファイル")
    parser.add_argument(
        "--cache-days", type=int, default=7, help="このキャッシュ日数以内ならAPIを呼ばず再利用する（既定7日）"
    )
    parser.add_argument("--no-cache", action="store_true", help="キャッシュを無視して全件再チェックする")
    parser.add_argument(
        "--max-age-days", type=int, default=90, help="AbuseIPDB側の集計対象期間（既定90日）"
    )
    parser.add_argument("--sleep", type=float, default=1.0, help="APIコール間隔（秒、既定1.0）")
    parser.add_argument("--min-score", type=int, default=0, help="この値未満のスコアは表示しない（既定0=全件表示）")
    parser.add_argument(
        "--max-calls", type=int, default=None, help="今回実行での新規API呼び出し数の上限（動作確認用）"
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="APIタイムアウト秒（既定10秒）")
    args = parser.parse_args()

    api_key = load_api_key(args.key_file)

    exclusions = get_whitelist_ufw()
    blklst = get_blocklist_ufw()
    targets = [e for e in blklst if str(e) not in exclusions]
    skipped = len(blklst) - len(targets)

    cache = {} if args.no_cache else load_cache(args.cache_file)

    results, calls_made, cache_hits, errors = check_entries(
        targets,
        api_key,
        cache,
        cache_file=args.cache_file,
        cache_days=args.cache_days,
        max_age_days=args.max_age_days,
        sleep=args.sleep,
        timeout=args.timeout,
        max_calls=args.max_calls,
    )

    print_table(results, min_score=args.min_score)
    print(
        "対象 %d件（ホワイトリスト除外 %d件）／ 今回API呼び出し %d回 ／ キャッシュ流用 %d件"
        % (len(targets), skipped, calls_made, cache_hits)
    )
    if errors:
        print("--- エラー・警告 ---")
        for e in errors:
            print(e)


if __name__ == "__main__":
    main()
