#!/usr/bin/python3
# -*- coding: utf-8 -*-
#
# blockset2.py — blockset.py の検出ロジック見直し版（2026-09-06）
#
# blockset.py本体（10年前に我流で作成）はmail.logの解析だけで手一杯だったため、
# 対象ログをmail.logに限らず auth.log（SSHブルートフォース）・syslog（Webレイヤー
# ＝リバースプロキシ経由の全ドメイン共通アクセスログ）にも広げ、検出パターン
# （pattern_func_*）を作り直したもの。ブロック方式（当初は ufw before.rules の書き換え。
# 2026-12-23 に ipset へ移行し、正本は /etc/ufw/blocklist.txt）
# や運用ワークフロー（手動トリアージ、閾値・除外リストの扱い）はblockset.pyを
# 踏襲し、変更していない。
#
# 変更点まとめ（詳細はserver_trans_plan/security_blockset_review.mdの
# 「検知パターンの洗い直し（2026-09-06）」参照）：
#
# [mail.log系]
#   1. postscreenの拒否（PREGREET/HANGUP/BARE NEWLINE/NOQUEUE reject等）を新規検知。
#      postscreenは拒否したコネクションを理由によらず必ず自分で
#      "DISCONNECT [IP]:port" を出して閉じる設計なので、この1パターンで
#      拒否理由を個別列挙せずに網羅できる（実測: 5週間で最多IPが404回の再犯）。
#   2. 既存のsmtpd disconnect検知から (auth|starttls) 限定を撤廃。
#      unknown=N/N（未知コマンド送信）やcommands=0/0（EHLOすら送らず切断）等、
#      auth/starttls以外の形で不完全終了しているセッションも対象化。
#   3. dovecotのimap-login/pop3-loginで「一度も認証を試みずに切断」された
#      TLS/プロトコルレベルのスキャンノイズを新規検知（実測: 最多IPが105回の再犯）。
#      背景ノイズ寄りのカテゴリだが再犯の集中度があるため対象に含めた。
#   4. 旧SSL_acceptパターン（^SSL_accept、re.matchで行頭アンカー）は削除。
#      実際のsyslog行は必ずタイムスタンプ＋ホスト名から始まるため行頭マッチは
#      構造上あり得ず、10年前から一度も機能したことのない死んだコードだった。
#      上記1・3で意図していたであろう検知は代替されている。
#
# [新規追加ログ系（実測: いずれも約1.5日分の実データで再犯IPの集中を確認済み）]
#   5. auth.logからSSHのパスワード総当たり（Failed password / Invalid user）を検知。
#      実測: 1.5日で12ユニークIP中9個が閾値5回超、最多253回。
#   6. nginx_root_container（全ドメイン共通のリバースプロキシ）のアクセスログから、
#      WordPressログイン総当たり（POST /wp-login.php・/xmlrpc.php）と、存在しない
#      パスへの404多発（脆弱性スキャナーの典型挙動）を検知。実測: wp-login系は
#      1.5日で116ユニークIP中3個が閾値超（最多103回）、404多発は157ユニークIP中
#      34個が閾値超（最多3052回）。
#      downstream側の個別nginx（nginx_wp等）はremote_addrがproxyの内部IPに
#      書き換わってしまいクライアントIPが取れないため対象外とし、実クライアント
#      IPが残るnginx_root_container側のログだけを見る。
#      【2026-09-07修正】当初はこのログが/var/log/syslogに混在していたため対象
#      パスをsyslogにしていたが、9/6に/etc/rsyslog.d/40-docker.confを復元して
#      以降はnginx_root_containerのログは専用の/var/log/docker/00_nginx_proxy_info.log
#      にのみ出力されるようになった（syslogには来なくなった）。この変更に追従して
#      いなかったため、復元後に発生した新規のWeb攻撃をblockset2.py本体（ufwブロック
#      判断用）が検知できなくなっていた不具合を修正し、対象パスをweb_log_default
#      （00_nginx_proxy_info.log）に切り替えた。logwatch側のカスタムサービス
#      web_security（logwatch_custom_report_design.md参照）は元々このファイルを
#      見ていたため影響なし。
#
# 現時点ではblockset.pyを置き換えるものではなく、並行稼働で検出結果を比較検証する
# ための別バージョン。/root/bin/blockset.pyのシンボリックリンクは意図的に張り替えて
# いない（本採用する場合は別途判断）。

import sys,os,glob
import argparse
import re
import numpy as np
from datetime import datetime, timezone, timedelta, tzinfo
import subprocess
# logrottateのgzipファイルに対応するため
import gzip

from logging import getLogger, StreamHandler, DEBUG, INFO
# check_entries()内のtqdmプログレスバーが表示されている間にlogger出力が発生すると
# バーの表示が崩れて残骸が残ることがあるため、logging_redirect_tqdmで両者を協調させる
# （2026-09-11、実機での見づらさの指摘を受けて追加）。
from tqdm.contrib.logging import logging_redirect_tqdm

loggerLevel = INFO

# for logger おまじない
logger = getLogger(__name__)
handler = StreamHandler()
handler.setLevel(loggerLevel)
logger.setLevel(loggerLevel)
logger.addHandler(handler)
logger.propagate = False

# ホワイトリストIPは before.rules 側（blacklist-ipset区間の外側にある
# "-A ufw-before-input -s <IP> -j ACCEPT" 行）を唯一の管理場所とし、
# ここではハードコードしない（blockset.py本体と同じ方式）。
# main() 冒頭で get_whitelist_ufw() の結果を代入する。
exclusions = []

maillog_default = "/var/log/mail.log"
authlog_default = "/var/log/auth.log"
syslog_default = "/var/log/syslog"
# 2026-09-06に/etc/rsyslog.d/40-docker.confを復元して以降、nginx_root_containerの
# アクセスログは/var/log/syslogには来ず、この専用ファイルにのみ出力される
# （daily rotate 14世代、詳細はCLAUDE.md「移行後の追加対応」参照）。
# Web層検知(pattern_func_web)はこちらを対象にする（2026-09-07修正）。
web_log_default = "/var/log/docker/00_nginx_proxy_info.log"

# before.rules はホワイトリスト（blacklist-ipset区間の外のACCEPT行）を読むためだけに使う。
# ブロックリスト本体は2026-12-23に ipset へ移行し、正本は blocklist_file。
# ufw起動時に /etc/ufw/before.init が blocklist_file を ipset 集合 ipset_name に読み込み、
# before.rules の区間内の2行（-m set --match-set）がその集合を参照する。
ipset_ufw = "/etc/ufw/before.rules"
ipset_start_line = "blacklist-ipset-S"
ipset_end_line = "blacklist-ipset-E"
blocklist_file = "/etc/ufw/blocklist.txt"
ipset_name = "blocklist"
ipset_cmd = "/usr/sbin/ipset"

tz_jst = timezone(timedelta(hours=9), name='JST')

# 関数定義
def array_count(array):
    """リスト中の重複数を集計して、データと登場回数のタプルのリストを作成して返す
    """
    dat = {}
    for i in array:
        dat[i] = dat[i] + 1 if i in dat.keys() else 1
    return dat

# IPV4形式のデータを扱うクラス、ネットマスクがあれば/ビット数で保管
class ipv4adrset:
    """
    IPV4形式のデータを扱うクラス、xxx.xxx.xxx.xxx or xxx.xxx.xxx.xxx/m
    __eq__(): ネットマスクのビットのみで比較
            例) 192.168.0.5 と 192.168.0.0/24 は等しいとする
    """
    def __init__(self):
        self.ips = []
        self.msk = 32
    def __init__(self, line = None):
        self.set_line(line)

    def set_line(self, line):
        if line is None:
            self.ips = []
            self.msk = 32
        else:
            res = re.match(r'^([0-9.]+)/([0-9]+)$', line)
            (ip, msk0) = (res.group(1), res.group(2)) if res else (line, 32)
            self.ips = [int(n) for n in ip.split('.')]
            self.msk = int(msk0)

    def set_mask(self, mask):
        if self.msk < mask:
            return self
        msks = [int('1'*n+'0'*(8-n), 2) for n in [8 if (mask - i*8) >= 8 else (mask - i*8) if (mask - i*8) > 0 else 0 for i in range(4)]]
        rip = list(np.array(self.ips) & np.array(msks))
        ret = ipv4adrset()
        ret.ips = rip
        ret.msk = mask
        return ret

    def __eq__(self, other):
        smsks = [int('1'*n+'0'*(8-n), 2) for n in [ 8 if (self.msk - i*8) >= 8 else (self.msk - i*8) if (self.msk - i*8) > 0 else 0 for i in range(4)]]
        omsks = [int('1'*n+'0'*(8-n), 2) for n in [ 8 if (other.msk - i*8) >= 8 else (other.msk - i*8) if (other.msk - i*8) > 0 else 0 for i in range(4)]]
        sip = list(np.array(self.ips) & np.array(smsks) & np.array(omsks))
        oip = list(np.array(other.ips) & np.array(smsks) & np.array(omsks))
        return sip == oip

    def __str__(self):
        return '.'.join(map(lambda i: str(i), self.ips)) + ('/' + str(self.msk) if self.msk < 32 else '')

    def __hash__(self):
        return self.ips[0] * 0x1000000 + self.ips[1] * 0x10000 + self.ips[2] * 0x100 + self.ips[3]

def int_tuple(str):
    """argparseで整数タプルの引数を読み取る関数"""
    t = tuple(map(lambda x: int(x), str.split(',')))
    return t

def ipv4adr(str):
    """ipv4adrset型の引数を読み取る関数"""
    a = ipv4adrset(str)
    return a

def ipv4adr_strict(s):
    """ipv4adrset型の引数を形式チェック付きで読み取る関数（-k/--check用）"""
    import ipaddress
    try:
        net = ipaddress.IPv4Network(s, strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError('invalid IPv4 address: %s' % s)
    return ipv4adrset(str(net.network_address) + ('/%d' % net.prefixlen if net.prefixlen < 32 else ''))

def readfile_info(readfunc):
    """読み出すファイル名をログ出力するデコレータ"""
    def wrapper(*arg):
        logger.info('use logfile : %s', arg[0])
        return readfunc(*arg)
    return wrapper

# ---- ここから検出パターン本体（blockset.pyからの変更点） ----

# (1) postfix smtpd の disconnect ログから、不正アクセスらしいIPアドレスを取り出す。
# blockset.py本体との違い：(auth|starttls) を含むことという限定を撤廃した。
# commands=X/Y 形式（X,Yが分離した表記）はpostfixがセッション異常終了時にのみ
# 使う書式で、正常完了時は commands=N（スラッシュなし）になるため、
# X/Y形式であること自体が「セッションが完走しなかった」ことの十分条件になる。
# これにより unknown=N/N（未知コマンド送信）や commands=0/0（EHLOすら送らず
# 切断）等、auth/starttls以外の形の異常も拾えるようになる。
def pattern_func_smtpd_disconnect(lst, line):
    if res := re.search(r'^.+ postfix.+disconnect.+\[([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\].* commands=[0-9]+/[0-9]+$', line):
        lst.append(res.group(1))
    return lst

# (2) postscreenが拒否したコネクションを検知する（新規）。
# postscreenはPASSしたコネクションだけを実際のsmtpdへ引き渡し、拒否した
# コネクションは理由（PREGREET/HANGUP/BARE NEWLINE/NOQUEUE reject等）によらず
# 必ず自分で "DISCONNECT [IP]:port" を出して閉じる（実測: CONNECT数 ≒
# PASS数 + DISCONNECT数）。そのため拒否理由ごとに個別パターンを作らなくても、
# この1本でpostscreen段階の拒否を網羅的に検知できる。
def pattern_func_postscreen(lst, line):
    if res := re.search(r'postscreen\[[0-9]+\]: DISCONNECT \[([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\]', line):
        lst.append(res.group(1))
    return lst

# (3) dovecotのimap-login/pop3-loginで「一度も認証を試みずに切断」された
# ものを検知する（新規）。TLSハンドシェイク失敗（SSL_accept() failed等）や
# 未知コマンド送信（Too many invalid commands）といった、ログイン試行以前の
# プロトコル/TLSレベルのスキャンが該当する。旧blockset.pyの "SSL_accept"
# パターンが本来意図していたと思われる検知対象（後述）を実質的に代替する。
def pattern_func_dovecot_scan(lst, line):
    if 'no auth attempts' not in line:
        return lst
    if res := re.search(r'(?:imap|pop3)-login: .*rip=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', line):
        lst.append(res.group(1))
    return lst

# 旧blockset.pyにあった以下のパターンは削除した（意図的）：
#   re.match(r'SSL_accept .+\[([0-9.]+)\]', line)
# 実際のsyslog行は必ずタイムスタンプ＋ホスト名から始まるため、re.matchによる
# 行頭アンカーでは構造上マッチしようがなく、2021年の旧ログで確認しても
# 一度もヒットしていない死んだコードだった（10年前の作成時点からのバグ、
# docker化やOS移行とは無関係）。上記(2)(3)が実質的な代替になっている。

# mail.log系の3つの検出関数をまとめて呼び出す統合パターン関数
def pattern_func_maillog_v2(lst, line):
    lst = pattern_func_smtpd_disconnect(lst, line)
    lst = pattern_func_postscreen(lst, line)
    lst = pattern_func_dovecot_scan(lst, line)
    return lst

# (5) auth.logからSSHのパスワード総当たり／存在しないユーザー名探索を検知する。
# 26.04のopenssh-serverはワーカープロセス名が"sshd-session"に変わっているため
# 旧来の"sshd"表記と両方にマッチするようにしている。
def pattern_func_sshd(lst, line):
    if res := re.search(r'sshd(?:-session)?\[[0-9]+\]: (?:Failed password|Invalid user).* from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', line):
        lst.append(res.group(1))
    return lst

# (6) nginx_root_container（jwilder/nginx-proxy、全ドメイン共通のリバースプロキシ）の
# アクセスログ（/var/log/docker/00_nginx_proxy_info.log）から、Webレイヤーの
# 不正アクセスらしいIPを抽出する。ログ行はdockerのsyslogロギングドライバ経由で
# "...nginx-root/nginx_root_container/<container_id>[<pid>]: <色付けエスケープ>
# <ホスト名> <クライアントIP> - <remote_user> [<timestamp>] "<method> <path>
# <proto>" <status> ..." という形で流れてくる。
# downstream側の個別nginx（nginx_wp等）はremote_addrがnginx_root_container自身の
# 内部IPに書き換わってしまうため対象外とし、実クライアントIPが残る
# nginx_root_container側のログだけを見る。
def pattern_func_web_login(lst, line):
    """WordPressのログイン画面／XML-RPCへのPOST（総当たり・増幅攻撃の定番標的）を検知する。
    ログイン成功（302リダイレクト）は除外する：総当たりは定義上ほぼ必ず失敗するはずで、
    成功レスポンスは攻撃の証拠にならない。2026-09-11、正規の管理者ログイン（自分自身の
    wp-adminログイン）が302込みで無条件カウントされ誤ブロックされた実機インシデントを
    受けて分離・修正した（旧pattern_func_webでは成功/失敗を区別していなかった）。"""
    if 'nginx-root/nginx_root_container' not in line:
        return lst
    res = re.search(r'\S+ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) \S+ \S+ \[[^\]]+\] "(POST|GET) ([^ "]+) HTTP/\S+" ([0-9]+)', line)
    if not res:
        return lst
    ip, method, path, status = res.group(1), res.group(2), res.group(3), res.group(4)
    if method == 'POST' and path.lower() in ('/wp-login.php', '/xmlrpc.php') and status != '302':
        lst.append(ip)
    return lst

def pattern_func_web_404(lst, line):
    """存在しないパスへの404多発 = 脆弱性スキャナーの典型的挙動、を検知する。
    ただし404はブラウザの自動リクエスト（apple-touch-icon.png等）、他サイト・
    アプリ側の壊れた/古いアセット参照、未インストールのアプリへのクライアントの
    定期ポーリング（Nextcloudクライアントがterms_of_serviceアプリの有無を確認する等）
    でも自サイト側の事情で自然発生するため、他の検知パターンより弱い証拠として扱う。
    呼び出し側（main()）でこのパターンだけ他より高い閾値（--count-404）を適用すること。
    2026-09-11、正規ユーザーの通常利用（自サイト閲覧・Nextcloud同期・WP編集）で
    自然発生した404の積み重ねだけで誤ブロックされた実機インシデントを受けて分離した。
    本当は「自サイトが保有していて当然のパスの404」と「そもそも存在し得ないパスへの
    404（スキャナー特有）」を区別できるのが理想だが、コンテンツ構成に依存し実装コストが
    高いため、まずは閾値を上げることで対応する（将来的な改善候補）。"""
    if 'nginx-root/nginx_root_container' not in line:
        return lst
    res = re.search(r'\S+ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) \S+ \S+ \[[^\]]+\] "(POST|GET) ([^ "]+) HTTP/\S+" ([0-9]+)', line)
    if not res:
        return lst
    ip, method, path, status = res.group(1), res.group(2), res.group(3), res.group(4)
    if status == '404':
        lst.append(ip)
    return lst

def pattern_func_web(lst, line):
    """pattern_func_web_login + pattern_func_web_404 をまとめて呼ぶ統合版。
    本番運用の閾値判定（main()内、404だけ閾値を分けたい箇所）ではなく、
    -s（AbuseIPDB確認）やpattern_func_all（単一ログファイル指定時の検証用途）など
    Web層をひとまとめの1パターンとして扱いたい箇所から使う。"""
    lst = pattern_func_web_login(lst, line)
    lst = pattern_func_web_404(lst, line)
    return lst

# 単一ログファイルを明示指定した場合（テスト・過去ログの再生用途）に使う統合
# パターン関数。ファイルの種類（mail.log/auth.log/syslog系のいずれか）を
# 判別せず全パターンを試すだけなので、無関係なパターンは単にマッチしない。
def pattern_func_all(lst, line):
    lst = pattern_func_maillog_v2(lst, line)
    lst = pattern_func_sshd(lst, line)
    lst = pattern_func_web(lst, line)
    return lst

# ---- ここまで検出パターン本体 ----

# ログファイルから不正アクセスらしいIPアドレスを取り出してリスト化する（gzipファイルはgzipモジュールのOPENを使用する）
# 切り出しパターンの分離バージョン。
# default_pathを指定すると、そのパスのローテーションファイル一式（*.gz含む）を
# 対象にする（mail.log/auth.log/syslogのそれぞれで呼び分けるための拡張）。
def get_iiplist(lfile, st, ed, pattern_func, default_path=None):
    if default_path is None:
        default_path = maillog_default
    mlogs = []
    if lfile is not None:
        mlogs = [lfile]
    else:
        mlogs = [x for x in glob.glob(default_path + '*') if re.match('.*(log|gz|[0-9])',x) and os.path.getmtime(x) > st.timestamp()]
        mlogs.sort(key=lambda x: os.path.getmtime(x))
    lst = []
    for logfile in mlogs:
        logger.info(logfile)
        try:
            with open(logfile, 'r', encoding='utf-8') if not re.search(r'\.gz$', logfile) else gzip.open(logfile, 'rt') as fh:
                for line in map(lambda ln: ln.rstrip('\n'), fh):
                    lst = pattern_func(lst, line)
        except FileNotFoundError:
            logger.error('file not found! : %s' % (logfile))
    return lst

# 現在設定中のblocklistをリスト化（正本 blocklist_file を読む。2026-12-23 ipset移行）
# 関数名は abuseipdb_check.py などからの呼び出しを変えないため ufw のまま残す。
def get_blocklist_ufw():
    blist = []
    try:
        with open(blocklist_file, 'r', encoding='utf-8') as fi:
            for line in fi:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if not re.match(r'^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$', line):
                    logger.warning('blocklist: 形式外の行を無視します : %s' % line)
                    continue
                logger.debug(line)
                blist.append(ipv4adrset(line))
    except FileNotFoundError:
        logger.error('file not found! : %s' % (blocklist_file))
        exit('file not found')
    except PermissionError:
        logger.error('can\'t read %s, please run as superuser!' % (blocklist_file))
        exit('permisson errro')
    return blist

# ipset集合の現在の登録件数（取得できなければNone）
def get_ipset_count():
    try:
        out = subprocess.run([ipset_cmd, 'list', ipset_name, '-t'],
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    res = re.search(r'^Number of entries: ([0-9]+)', out, re.M)
    return int(res[1]) if res else None

# ホワイトリスト（除外IP）を before.rules から読み取る。
# blacklist-ipset区間の外側にある "-A ufw-before-input -s <IP> -j ACCEPT" 行が対象
# （区間内側はblockset自身が書くauto-blocklist行なので除外）。
def get_whitelist_ufw():
    wlist = []
    in_blocklist = False
    try:
        with open(ipset_ufw, 'r', encoding='utf-8') as fi:
            for line in fi:
                if re.search(ipset_start_line, line):
                    in_blocklist = True
                    continue
                if re.search(ipset_end_line, line):
                    in_blocklist = False
                    continue
                if in_blocklist:
                    continue
                res = re.match(r'^-A ufw-before-input -s ([0-9./]+) -j ACCEPT', line)
                if res:
                    wlist.append(res.group(1))
    except FileNotFoundError:
        logger.warning('%s not found, whitelist is empty' % (ipset_ufw))
    except PermissionError:
        logger.warning('can\'t read %s, whitelist is empty (run as superuser)' % (ipset_ufw))
    return wlist

# ---- ここから -y（活動停止エントリの解除候補提示）関連 ----
# 対象ログ(mail.log/auth.log/web_log)ごとの検知用パターン関数の対応表。
# -yでは検知件数の閾値(--count)は使わず、1回でも検知があれば「当ホストで
# まだ活動あり」として解除候補から除外する（閾値以下だからといって完全に
# 無害とは言えないため、解除判定は閾値なしの厳しい側に倒す）。
_WHITELIST_LOG_SOURCES = [
    (maillog_default, pattern_func_maillog_v2),
    (authlog_default, pattern_func_sshd),
    (web_log_default, pattern_func_web),
]

def get_available_log_span_days(default_path):
    """default_path*で実際に残っているログ世代（logrotateの.gz含む）のうち
    最古のmtimeから現在までの経過日数を返す。ログ源ごとに保持設定
    （weekly*4 vs daily*14等）が違うため、"-D30相当"を名乗るために
    実際に何日分確認できたかを算出し、結果表示で明記するのに使う。
    ファイルが1つも無ければ0を返す。"""
    files = glob.glob(default_path + '*')
    if not files:
        return 0.0
    oldest = min(os.path.getmtime(f) for f in files)
    return (datetime.now().timestamp() - oldest) / 86400

def get_local_detected_ips():
    """3系統ログの現存する全世代を走査し、閾値を問わず1回でも検知パターンに
    マッチしたIPアドレスの集合と、ログ源ごとの実確認日数(get_available_log_span_days)
    を返す。-D引数には依存せず、実際にディスク上に残っている範囲を丸ごと見る
    （-D30を指定しても物理的に30日分残っていないログ源があるため）。"""
    detected = set()
    spans = {}
    now = datetime.now(tz_jst)
    for path, pattern_func in _WHITELIST_LOG_SOURCES:
        span_days = get_available_log_span_days(path)
        spans[path] = span_days
        # st を実際に残っている最古世代より前に設定し、現存する全ファイルを対象にする
        st = now - timedelta(days=span_days + 1)
        detected.update(get_iiplist(None, st, now, pattern_func, default_path=path))
    return detected, spans

def find_whitelist_candidates(cache_days=7, min_age_days=60):
    """blocklist中から解除候補を選ぶ。
    対象は /24 以下（msk>=24）のエントリのみ：/16・/20はAbuseIPDBの
    check-block(/24までしか対応しない)では代表アドレス1点しか確認できず、
    誤って範囲全体を解除する危険があるため対象外とする。
    条件（該当エントリのmskにより判定内容が変わる。詳細はコメント参照）：
      - 当ホストの現存ログ全期間で検知が1回も無いこと（get_local_detected_ips）
      - AbuseIPDBでscore=0 かつ 期間内report=0であること
      - /32のみ：最終報告(lastReportedAt)がmin_age_days（既定60日）以上前、
        または報告自体が一度も無いこと。
        当初は365日にしていたが、/24側がAbuseIPDB無料枠のcheck-block API上限
        (30日, FREE_TIER_CHECK_BLOCK_MAX_AGE)により実質30日基準にしかできない
        非対称さ（/32だけ極端に長く残り続ける）が気になったため、2026-09-11に
        60日へ短縮した（365日と30日の折衷。/24と完全に同じ30日にはせず、
        「1ヶ月静かならもう来ない」と決め切るには一段階の余裕を残す趣旨）。
        /24側は変わらず、この日数条件自体を適用しない（check-block API上限のため
        検証不能。代わりに結果へその旨を注記する）。
    戻り値: (eligible, skipped_wide, spans, errors)
      eligible: [(key, msk, info, note), ...]
    """
    from abuseipdb_check import (
        load_api_key, load_cache, check_entries,
        DEFAULT_KEY_FILE, DEFAULT_CACHE_FILE, FREE_TIER_CHECK_BLOCK_MAX_AGE,
    )

    blklst = get_blocklist_ufw()
    candidates = [e for e in blklst if e.msk >= 24]
    skipped_wide = len(blklst) - len(candidates)

    local_detected, spans = get_local_detected_ips()
    locally_active = set()
    for ip in local_detected:
        adr = ipv4adrset(ip)
        for e in candidates:
            if adr == e:  # __eq__は狭い方のマスクで包含判定される
                locally_active.add(str(e))
    to_check = [e for e in candidates if str(e) not in locally_active]

    api_key = load_api_key(DEFAULT_KEY_FILE)
    cache = load_cache(DEFAULT_CACHE_FILE)
    with logging_redirect_tqdm(loggers=[logger]):
        results, calls_made, cache_hits, errors = check_entries(
            to_check, api_key, cache, cache_file=DEFAULT_CACHE_FILE,
            cache_days=cache_days, max_age_days=min_age_days, sleep=1.0, timeout=10.0)
        logger.info('AbuseIPDB確認(-y): %d件中%d件を新規問い合わせ、%d件はキャッシュ流用'
                     % (len(to_check), calls_made, cache_hits))

    eligible = []
    for key, msk, info in results:
        if info["score"] != 0 or info["total_reports"] != 0:
            continue
        if msk == 32:
            last = info.get("last_reported")
            if last and last != "-":
                try:
                    age_days = (datetime.now(timezone.utc)
                                - datetime.fromisoformat(last.replace("Z", "+00:00"))).days
                except ValueError:
                    age_days = None
                if age_days is None or age_days < min_age_days:
                    continue
                note = "score0/report0、最終報告%sで%d日以上経過" % (last, min_age_days)
            else:
                note = "score0/report0、報告履歴なし"
        else:
            note = ("score0/report0（AbuseIPDB無料枠のためcheck-blockは直近%d日のみ確認、"
                     "1年条件は判定不能のため未適用）" % FREE_TIER_CHECK_BLOCK_MAX_AGE)
        eligible.append((key, msk, info, note))

    return eligible, skipped_wide, spans, errors
# ---- ここまで -y 関連 ----

# 指定アドレスがブロックリストのどのエントリーに含まれるかを調べる（-k/--check）。
# ipv4adrset.__eq__ は双方の短い方のマスクで比較するため、問い合わせ側が
# 広いネットワーク（例: 1.2.0.0/16）だと一部だけ重なる狭いエントリー
# （1.2.3.0/24）でも一致扱いになってしまう。ここでは「エントリーが問い合わせ
# 範囲を丸ごと含む」場合だけをブロック済みとみなすため、マスク長も条件に加える。
def check_blocked(addr, blklst):
    return [b for b in blklst if b.msk <= addr.msk and b == addr]

# IPアドレスオーダーチェック　変数チェック用デコレータ
def oderck_argck(orderck_func):
    def wrapper(*arg):
        checkmask = arg[2]
        checkcount = arg[3]
        if checkmask not in range(1,33):
            sys.exit('order mask error')
        if checkcount < 1:
            sys.exit('order check count error')
        return orderck_func(*arg)
    return wrapper

# IPアドレスオーダーチェック
@oderck_argck
def address_oder_check(newips, iplist, checkmask, checkcount, debug=False):
    orderdict = {}
    for adr in map(lambda x: ipv4adrset(x), newips):
        hashadr = adr.set_mask(checkmask)   # マスクビットを設定する（対象の方が小さなマスクであれば無視）
        hashstr = str(hashadr)
        if debug:
            print(hashstr)
        if hashstr not in orderdict:
            orderdict[hashstr] = []
        orderdict[hashstr].append(adr)
    for key, itm in orderdict.items():
        if len(itm) >= checkcount:
            for i in itm:
                print(str(key), ' <= ', str(i))
            newips = list(map(lambda x: x[0] if len(x[1]) > 1 else str(x[1][0]), orderdict.items()))
    # order対象外の検出IPアドレスを除く
    newips = list(filter(lambda x: x not in map(lambda ip: str(ip), iplist), newips))
    return newips

# ブロックリストをアップデートする（ipset版、2026-12-23移行）
# 1. 正本 blocklist_file を一時ファイル経由で置き換える（途中で落ちても正本は壊れない）
# 2. ipset restore で一時集合を作って swap し、稼働中の集合を丸ごと入れ替える
#    （ufw reload は不要。before.rules は -m set --match-set の2行で固定）
# before.init start も同じ手順で正本を読み込むので、再起動後も同じ内容になる。
def set_blocklist_ufw(newips):
    seen = set()
    entries = []
    for x in newips:
        if x not in seen:
            seen.add(x)
            entries.append(x)
    entries.sort(key=lambda x: ipv4adrset(x).ips)

    # 取り違えでリストが空になる・大半が消える事故を防ぐ（旧方式では起こりえた）
    current = len(get_blocklist_ufw())
    if len(entries) == 0 and current > 0:
        logger.error('更新後のblocklistが0件になるため中止します（現在 %d件）' % current)
        exit(1)
    if current > 0 and len(entries) < current / 2:
        logger.error('更新後のblocklistが %d件 → %d件と半分未満になるため中止します。'
                     '意図した操作なら %s を直接編集してください' % (current, len(entries), blocklist_file))
        exit(1)

    tmp = blocklist_file + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as fo:
            fo.write(''.join(e + '\n' for e in entries))
        os.chmod(tmp, 0o640)
        os.replace(tmp, blocklist_file)
    except PermissionError:
        logger.error('can\'t write to %s please run as superuser!' % blocklist_file)
        exit(1)
    logger.info('update %s : %d件 → %d件' % (blocklist_file, current, len(entries)))

    tmpset = ipset_name + '-tmp'
    script = 'create %s hash:net family inet maxelem 65536 -exist\n' % ipset_name
    script += 'create %s hash:net family inet maxelem 65536 -exist\n' % tmpset
    script += 'flush %s\n' % tmpset
    script += ''.join('add %s %s\n' % (tmpset, e) for e in entries)
    script += 'swap %s %s\n' % (tmpset, ipset_name)
    script += 'destroy %s\n' % tmpset
    res = subprocess.run([ipset_cmd, 'restore', '-exist'], input=script,
                         capture_output=True, text=True)
    if res.returncode != 0:
        subprocess.run([ipset_cmd, 'destroy', tmpset], capture_output=True)
        logger.error('ipset への反映に失敗しました（%s は更新済み）: %s'
                     % (blocklist_file, res.stderr.strip()))
        logger.error('復旧するには sudo /etc/ufw/before.init start を実行してください')
        exit(1)
    logger.info('update ipset %s : %s件' % (ipset_name, get_ipset_count()))

def main():
    # オプション解析
    parser = argparse.ArgumentParser(description='blockset2.py collection of unauthorized access list and update the ipset blocklist - detection patterns reworked 2026-09-06, ipset since 2026-12-23')
    parser.add_argument('logfile', nargs='?', help='input log file (omit to scan the 3 default sources: ' + maillog_default + ', ' + authlog_default + ', ' + web_log_default + ')', default=None)
    parser.add_argument('-n', '--none', action='store_true', help='Check only mode.')
    parser.add_argument('-f', '--force', action='store_true', help='bloclist force update, unless new record.')
    parser.add_argument('-d', '--debug', action='store_true', help='debug print mode')
    parser.add_argument('-u', '--update', action='store_true', help='blocklist update (/etc/ufw/blocklist.txt and ipset, no ufw reload)')
    parser.add_argument('-l', '--list', action='store_true', help='display blocklist')
    parser.add_argument('-o', '--orderck', type=int_tuple, metavar='MASK,COUNT', help='ipset order ckeck')
    parser.add_argument('-c', '--count', type=int, help='abuse count（Web層の404単独検知には適用されない。--count-404参照）', default = 5)
    parser.add_argument('-C', '--count-404', type=int, metavar='COUNT',
                         help='Web層の404単独検知(pattern_func_web_404)にのみ適用する閾値。'
                              '404はブラウザの自動リクエストや自サイト側の壊れたアセット参照でも'
                              '自然発生し他の検知パターンより弱い証拠のため、--countより高めの'
                              '既定値にしている（2026-09-11、正規利用の誤ブロックを受けて分離）。',
                         default=100)
    parser.add_argument('-G', '--gray-score', type=int, metavar='SCORE',
                         help='404単独検知が--count以上--count-404未満（グレーゾーン）のIPを'
                              'AbuseIPDBに照会し、このscore以上ならローカル閾値未達でも'
                              'ブロック候補に含める（既定50）。ローカル証拠だけでは弱い404を、'
                              '外部レピュテーションで補強判定するための仕組み。'
                              'APIキー未設定・通信エラー時は安全側に倒し、グレーゾーンは'
                              '見送る（ツール自体は止めない）。',
                         default=50)
    parser.add_argument('-a', '--address', type=ipv4adr, help='individually address entry to blacklist')
    parser.add_argument('-r', '--remove', type=ipv4adr, help='remove address entry from blacklist')
    parser.add_argument('-D', '--days', type=int, help='days of collection', default=1)
    parser.add_argument('-s', '--search', type=int, metavar='NUM',
                         help='出現回数上位NUM件の新規候補についてAbuseIPDBで悪質度を確認し、'
                              'New record表示に併記する（abuseipdb_check.pyのkey-file/cache-fileを共用）')
    parser.add_argument('-y', '--whitelist-check', action='store_true',
                         help='blocklist中の/24以下のエントリについて、当ホストでの検知が現存ログ全期間で'
                              '無く、かつAbuseIPDBでscore0/report0（/32はさらに最終報告1年以上前 or 無し）'
                              'のものを解除候補として提示し、確認(y/N)後にblocklistから解除してipsetに'
                              '反映する。-nと併用時は候補提示のみで解除は行わない。')
    parser.add_argument('-k', '--check', type=ipv4adr_strict, nargs='+', metavar='IP',
                         help='指定IPアドレス（複数可、CIDR可）がブロック対象になっているかを確認し、'
                              'ブロックエントリー数と合わせて表示する（ログ走査・更新は行わない）。'
                              '終了コード: 全件ブロック済なら0、未ブロックが1件でもあれば1')

    args = parser.parse_args()

    # オプション分岐
    if args.none:
        logger.info('Check only mode.')
    if args.force:
        logger.info('firewalld(ipset) force update.')
    if args.debug:
        logger.info('Debug print mode.')
    if args.orderck:
        logger.info('ipset order mode.')
        logger.info('mask bits : %s' % str(args.orderck[0]))
        logger.info('count     : %s' % str(args.orderck[1]))

    global exclusions
    exclusions = get_whitelist_ufw()

    if args.whitelist_check:
        # -y: 独立した動作モード。通常のログスキャン(-D日数分の新規検知)とは
        # 目的が違う（既存blocklistの中から解除できそうなものを探す）ため、
        # 以降の共通ロジックには合流させずここで完結させる。
        eligible, skipped_wide, spans, ab_errors = find_whitelist_candidates()
        for e in ab_errors:
            logger.warning(e)
        logger.info('確認期間 mail.log/auth.log: 実質%.1f日 / Web層: 実質%.1f日 (それぞれのログの実際の保持日数)'
                     % (spans.get(maillog_default, 0.0), spans.get(web_log_default, 0.0)))
        logger.info('/16・/20など範囲全体を検証できないエントリ %d件は対象外' % skipped_wide)
        if not eligible:
            logger.info('解除候補なし')
            exit(0)
        print('解除候補 (%d件):' % len(eligible))
        for key, msk, info, note in eligible:
            print('  %-18s %s' % (key, note))
        if args.none:
            logger.info('Check only mode のため解除は行いません。')
            exit(0)
        ans = input('上記%d件をblocklistから解除しますか？ [y/N]: ' % len(eligible))
        if ans.strip().lower() != 'y':
            print('中止しました。blocklistは変更していません。')
            exit(0)
        remove_keys = {key for key, _, _, _ in eligible}
        blklst = get_blocklist_ufw()
        newips = [str(x) for x in blklst if str(x) not in remove_keys]
        set_blocklist_ufw(newips)
        print('%d件を解除し、ipsetに反映しました。' % len(eligible))
        exit(0)

    if args.check:
        # -k/--checkは参照専用。ログ走査もblocklist更新も行わずに結果だけ表示して終了する。
        blklst = get_blocklist_ufw()
        all_blocked = True
        for addr in args.check:
            matched = check_blocked(addr, blklst)
            wl = ' (whitelist)' if str(addr) in exclusions else ''
            if matched:
                logger.info('%s : BLOCKED by %s%s' % (addr, ', '.join(map(str, matched)), wl))
            else:
                all_blocked = False
                logger.info('%s : not blocked%s' % (addr, wl))
        logger.info('block entries : %d' % len(blklst))
        n_set = get_ipset_count()
        if n_set is None:
            logger.warning('ipset %s の件数を取得できません（集合が無い、または権限不足）' % ipset_name)
        elif n_set != len(blklst):
            logger.warning('ipset %s は %d件で、%s と一致しません。sudo /etc/ufw/before.init start で読み込み直してください'
                           % (ipset_name, n_set, blocklist_file))
        exit(0 if all_blocked else 1)

    now = datetime.now(tz_jst)
    st = (now - timedelta(days=args.days))
    ed = now

    if args.address or args.remove:
        # -a/-rは特定の1アドレスだけを対象にした単発の手動メンテナンス操作。
        # ログスキャンを実行して自然検出候補まで一緒に混ぜてしまうと、
        # 「-aで指定した1件のつもりが、その時点で閾値超えしていた別のIPまで
        # 同時にblocklistへ登録される」という意図しない副作用になる
        # （mail.logのみを見ていたblockset.py本体では検出頻度が低く目立たなかったが、
        # 3系統・広範囲パターンのblockset2.pyでは閾値超えの候補がほぼ常時存在するため
        # 実害として顕在化した。2026-09-07、実機再現の上で修正）。
        # そのためログスキャン自体を行わず、指定アドレスの追加/削除だけに限定する。
        if args.logfile:
            logger.warning('-a/-rが指定されているため、logfile指定(%s)は無視されます' % args.logfile)
        siplist = []
        web404list = []
    elif args.logfile:
        # ファイルを明示指定した場合は種類を判別せず全パターンをまとめて適用する
        # （過去ログの再生・特定ファイルでの検証用途）。404だけ閾値を分ける仕組みは
        # 本番運用（3系統走査）のみ対象とし、こちらは従来通りpattern_func_all一本で扱う。
        siplist = get_iiplist(args.logfile, st, ed, pattern_func_all)
        web404list = []
    else:
        # 本番運用時：mail.log/auth.log/syslogの3系統をそれぞれ専用パターンで走査し、
        # 検出結果（IPアドレスの出現リスト）を1本にまとめる。ブロック先はufwの
        # 同じブロックリストなので、どのログ由来かは区別せず合算してよい。
        # Web層のみ、404（pattern_func_web_404）を切り離してsiplistに含めず別集計する
        # （--count-404で他より高い閾値を適用するため。理由はpattern_func_web_404の
        # docstring参照）。wp-login/xmlrpcへのPOST（pattern_func_web_login）は従来通り
        # 他の検知パターンと同じsiplistに合算し--countで判定する。
        siplist = []
        siplist += get_iiplist(None, st, ed, pattern_func_maillog_v2, default_path=maillog_default)
        siplist += get_iiplist(None, st, ed, pattern_func_sshd, default_path=authlog_default)
        siplist += get_iiplist(None, st, ed, pattern_func_web_login, default_path=web_log_default)
        web404list = get_iiplist(None, st, ed, pattern_func_web_404, default_path=web_log_default)

    if args.list:
        blklst = get_blocklist_ufw()
        logger.info("block list:")
        for ip in blklst:
            logger.info(ip)
        exit(0)

    # IPアドレス、登場回数のタプルリストにする
    items = array_count(siplist)
    items404 = array_count(web404list)
    if args.address:
        items[str(args.address)] = 100

    iplist = []

    # 対象ログに登場したIPアドレス集計を表示する（Debug）
    if args.debug:
        print(exclusions)
        for k in items:
            exclude = True if k in exclusions else False
            logger.info('Redord : %s (%d)%s' % (k, items[k], "" if exclude == False else "exclusion"))
        for k in items404:
            exclude = True if k in exclusions else False
            logger.info('Redord(404) : %s (%d)%s' % (k, items404[k], "" if exclude == False else "exclusion"))

    #一定数(5)以上の出現回数の物のみの IPV4アドレスリストを作成する
    iplist = list(map(lambda t: ipv4adrset(t[0]), filter(lambda t: t[1] >= args.count, items.items())))

    # 設定中のブロックリスト（グレーゾーン判定でも「既にブロック済みか」を使うため先に取得する）
    blklst = get_blocklist_ufw()
    newips = list(map(lambda x: str(x), blklst))

    # 404単独検知は--count-404（既定100、--countより高め）を適用し、iplistへ合流する。
    # 表示用の出現回数（items[s]）が参照できるよう、404のみでitemsに無いキーを補完する。
    iplist404 = list(map(lambda t: ipv4adrset(t[0]), filter(lambda t: t[1] >= args.count_404, items404.items())))
    for k, v in items404.items():
        items.setdefault(k, v)

    # 404グレーゾーン（--count以上--count-404未満）はAbuseIPDBのscoreで補強判定する。
    # ローカル証拠（404）だけでは弱く、正規利用の積み重ねでも誤って閾値に達しうる
    # （2026-09-11の実機インシデント参照）ため、閾値未達のままでは見送り、
    # 外部レピュテーションで確認できたものだけを早期ブロック対象に加える。
    abuse_info = {}
    gray_candidates = [ip for ip, cnt in items404.items()
                        if args.count <= cnt < args.count_404
                        and ip not in exclusions and ip not in newips]
    if gray_candidates:
        try:
            from abuseipdb_check import (
                load_api_key, load_cache, check_entries,
                DEFAULT_KEY_FILE, DEFAULT_CACHE_FILE,
            )
            gray_key = load_api_key(DEFAULT_KEY_FILE)
            gray_cache = load_cache(DEFAULT_CACHE_FILE)
            with logging_redirect_tqdm(loggers=[logger]):
                gray_results, gray_calls, gray_hits, gray_errors = check_entries(
                    [ipv4adrset(ip) for ip in gray_candidates], gray_key, gray_cache,
                    cache_file=DEFAULT_CACHE_FILE, cache_days=7, max_age_days=90,
                    sleep=1.0, timeout=10.0)
                for e in gray_errors:
                    logger.warning(e)
                logger.info('404グレーゾーンAbuseIPDB確認: %d件中%d件を新規問い合わせ、%d件はキャッシュ流用'
                             % (len(gray_candidates), gray_calls, gray_hits))
            for key, msk, info in gray_results:
                abuse_info[key] = info
                if info['score'] >= args.gray_score:
                    iplist404.append(ipv4adrset(key))
        except SystemExit:
            logger.warning('AbuseIPDBのAPIキーが利用できないため、404グレーゾーン(%d件)の'
                            '補強判定はスキップします（安全側に倒し未ブロック）' % len(gray_candidates))

    iplist += [x for x in iplist404 if x not in iplist]

    # 今回登場したblocklist候補を登録済でないものに絞る
    iplist = list(filter(lambda ip: ip not in blklst, iplist))
    iplist.sort(key = lambda x: x.ips)

    # -s/--search: 出現回数上位NUM件についてAbuseIPDBの悪質度を確認する
    # （この時点のiplistはログ由来の候補なので全件/32、str(x)がそのままIP文字列になる）。
    # BAN判定には使わない、New record表示に添えるだけの参考情報。
    # ホワイトリストIP（自分の固定IP等）は先に除いてから上位を選ぶ
    # （既に安全と分かっているものにAPI枠を無駄使いしないため）。
    # abuse_infoは404グレーゾーン判定（上記）で既に一部埋まっている場合があるため、
    # ここではリセットせず追記する。
    if args.search:
        search_pool = [x for x in iplist if str(x) not in exclusions]
        top_candidates = sorted(search_pool, key=lambda x: items[str(x)], reverse=True)[:args.search]
        if top_candidates:
            from abuseipdb_check import (
                load_api_key, load_cache, save_cache, check_entries,
                DEFAULT_KEY_FILE, DEFAULT_CACHE_FILE,
            )
            abuse_key = load_api_key(DEFAULT_KEY_FILE)
            abuse_cache = load_cache(DEFAULT_CACHE_FILE)
            with logging_redirect_tqdm(loggers=[logger]):
                results, calls_made, cache_hits, ab_errors = check_entries(
                    top_candidates, abuse_key, abuse_cache, cache_file=DEFAULT_CACHE_FILE,
                    cache_days=7, max_age_days=90, sleep=1.0, timeout=10.0)
                for key, msk, info in results:
                    abuse_info[key] = info
                for e in ab_errors:
                    logger.warning(e)
                logger.info('AbuseIPDB確認: 出現回数上位%d件中%d件を新規問い合わせ、%d件はキャッシュ流用'
                             % (len(top_candidates), calls_made, cache_hits))

    # 新規分を表示
    for k in iplist:
        s = '.'.join(map(lambda i: str(i), k.ips))
        exclude = True if str(k) in exclusions else False
        if not args.orderck:
            info = abuse_info.get(s)
            abuse_suffix = ' [AbuseIPDB score=%d 国=%s 報告=%d]' % (info['score'], info['country'], info['total_reports']) if info else ''
            logger.info('New record : %s (%d)%s%s' % (s, items[s],  "" if exclude == False else " exclusion", abuse_suffix))

    # 除外処理
    iplist = [x for x in iplist if str(x) not in exclusions]
    if args.debug:
        for k in iplist:
            logger.info("reporting list: %s" % (str(k)))
    # 新規分がなければ終了
    if len(iplist) == 0:
        if not (args.force or args.orderck or args.remove):
            logger.info('no action')
            exit(0)

    # ipset のIPアドレスリストに iplist を加える
    newips += map(lambda ip: str(ip), iplist)

    if args.remove:
        newips = [ip for ip in newips if ip != str(args.remove)]
        print('remove ip %s from blocklist' % str(args.remove))
        args.update = True

    # オーダーチェック(関数呼び出し後アドレスセグメントをキーにソート)
    if args.orderck:
        newips = sorted(address_oder_check(newips, iplist, args.orderck[0], args.orderck[1], args.debug), key=lambda x: ipv4adrset(x).ips)

    # ブロックリストの更新
    # アップデートフラグの場合は blocklist.txt と ipset を更新する（ufw reload は不要）
    if args.update:
        set_blocklist_ufw(newips)

if __name__ == '__main__':
    main()
