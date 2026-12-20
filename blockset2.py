#!/usr/bin/python3
# -*- coding: utf-8 -*-
#
# blockset2.py — blockset.py の検出ロジック見直し版（2026-09-06）
#
# blockset.py本体（10年前に我流で作成）はmail.logの解析だけで手一杯だったため、
# 対象ログをmail.logに限らず auth.log（SSHブルートフォース）・syslog（Webレイヤー
# ＝リバースプロキシ経由の全ドメイン共通アクセスログ）にも広げ、検出パターン
# （pattern_func_*）を作り直したもの。ブロック方式（ufw before.rulesの書き換え等）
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

ipset_ufw = "/etc/ufw/before.rules"
ipset_start_line = "blacklist-ipset-S"
ipset_end_line = "blacklist-ipset-E"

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
    """ipv4adrset型の引数を形式チェック付きで読み取る関数（-C/--check用）"""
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
def pattern_func_web(lst, line):
    if 'nginx-root/nginx_root_container' not in line:
        return lst
    res = re.search(r'\S+ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) \S+ \S+ \[[^\]]+\] "(POST|GET) ([^ "]+) HTTP/\S+" ([0-9]+)', line)
    if not res:
        return lst
    ip, method, path, status = res.group(1), res.group(2), res.group(3), res.group(4)
    # WordPressのログイン画面／XML-RPCへのPOST（総当たり・増幅攻撃の定番標的）
    if method == 'POST' and path.lower() in ('/wp-login.php', '/xmlrpc.php'):
        lst.append(ip)
    # 存在しないパスへの404多発 = 脆弱性スキャナーの典型的挙動
    elif status == '404':
        lst.append(ip)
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

# 現在設定中のblocklistをリスト化
def get_blocklist_ufw():
    blist = []
    try:
        with open(ipset_ufw, 'r', encoding='utf-8') as fi:
            for line in fi:
                if re.search(ipset_start_line, line):
                    break
            for line in fi:
                res = re.match('^-A ufw-before-input.+ ([0-9./]+) .*', line)
                if res:
                    logger.debug(res[1])
                    blist.append(ipv4adrset(res[1]))
                if re.search(ipset_end_line, line):
                    break
    except FileNotFoundError:
        logger.error('file not found! : %s' % (ipset_ufw))
        exit('file not found')
    except PermissionError:
        logger.error('can\'t read %s, please run as superuser!' % (ipset_ufw))
        exit('permisson errro')
    return blist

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

# 指定アドレスがブロックリストのどのエントリーに含まれるかを調べる（-C/--check）。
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

# ブロックリストをアップデートする（ufw版）
def set_blocklist_ufw(newips):
    # before.rules への追加行の作成(ログ出力とDocker対応)
    ipset_lines = '\n'.join(map(lambda x: '-A ufw-before-input -s ' + x + ' -j auto-blocklist' ,newips)) + '\n'
    ipset_lines += '\n'.join(map(lambda x: '-A DOCKER-USER -s ' + x + ' -j docker-blocklist' ,newips)) + '\n'
    write_data = ''
    try:
        with open(ipset_ufw, 'r', encoding='utf-8') as fi:
            for line in fi:
                write_data += line
                if re.search(ipset_start_line, line):
                    write_data += ipset_lines
                    break
            for line in fi:
                if re.search(ipset_end_line, line):
                    write_data += line
                    break
            for line in fi:
                write_data += line
    except FileNotFoundError:
        logger.error('before.rules file not found!')
        exit(1)
    except PermissionError:
        logger.error('can\'t read before.rules please check permission!')
        exit(1)
    try:
        logger.info('update ufw before.rules')
        with open(ipset_ufw, 'w', encoding='utf-8') as fo:
            fo.write(write_data)
        subprocess.call(['/usr/sbin/ufw','reload'])
    except PermissionError:
        logger.error('can\'t write to before.rules please check permission!')
        exit(1)

def main():
    # オプション解析
    parser = argparse.ArgumentParser(description='blockset2.py collection of unauthorized access list and restart firewall(ufw) - detection patterns reworked 2026-09-06')
    parser.add_argument('logfile', nargs='?', help='input log file (omit to scan the 3 default sources: ' + maillog_default + ', ' + authlog_default + ', ' + web_log_default + ')', default=None)
    parser.add_argument('-n', '--none', action='store_true', help='Check only mode.')
    parser.add_argument('-f', '--force', action='store_true', help='bloclist force update, unless new record.')
    parser.add_argument('-d', '--debug', action='store_true', help='debug print mode')
    parser.add_argument('-u', '--update', action='store_true', help='blocklist update and restart firewall(ufw)')
    parser.add_argument('-l', '--list', action='store_true', help='display blocklist')
    parser.add_argument('-o', '--orderck', type=int_tuple, metavar='MASK,COUNT', help='ipset order ckeck')
    parser.add_argument('-c', '--count', type=int, help='abuse count', default = 5)
    parser.add_argument('-a', '--address', type=ipv4adr, help='individually address entry to blacklist')
    parser.add_argument('-r', '--remove', type=ipv4adr, help='remove address entry from blacklist')
    parser.add_argument('-D', '--days', type=int, help='days of collection', default=1)
    parser.add_argument('-s', '--search', type=int, metavar='NUM',
                         help='出現回数上位NUM件の新規候補についてAbuseIPDBで悪質度を確認し、'
                              'New record表示に併記する（abuseipdb_check.pyのkey-file/cache-fileを共用）')
    parser.add_argument('-C', '--check', type=ipv4adr_strict, nargs='+', metavar='IP',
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

    if args.check:
        # -C/--checkは参照専用。ログ走査もblocklist更新も行わずに結果だけ表示して終了する。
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
    elif args.logfile:
        # ファイルを明示指定した場合は種類を判別せず全パターンをまとめて適用する
        # （過去ログの再生・特定ファイルでの検証用途）
        siplist = get_iiplist(args.logfile, st, ed, pattern_func_all)
    else:
        # 本番運用時：mail.log/auth.log/syslogの3系統をそれぞれ専用パターンで走査し、
        # 検出結果（IPアドレスの出現リスト）を1本にまとめる。ブロック先はufwの
        # 同じブロックリストなので、どのログ由来かは区別せず合算してよい。
        siplist = []
        siplist += get_iiplist(None, st, ed, pattern_func_maillog_v2, default_path=maillog_default)
        siplist += get_iiplist(None, st, ed, pattern_func_sshd, default_path=authlog_default)
        siplist += get_iiplist(None, st, ed, pattern_func_web, default_path=web_log_default)

    if args.list:
        blklst = get_blocklist_ufw()
        logger.info("block list:")
        for ip in blklst:
            logger.info(ip)
        exit(0)

    # IPアドレス、登場回数のタプルリストにする
    items = array_count(siplist)
    if args.address:
        items[str(args.address)] = 100

    iplist = []

    # 対象ログに登場したIPアドレス集計を表示する（Debug）
    if args.debug:
        print(exclusions)
        for k in items:
            exclude = True if k in exclusions else False
            logger.info('Redord : %s (%d)%s' % (k, items[k], "" if exclude == False else "exclusion"))

    #一定数(5)以上の出現回数の物のみの IPV4アドレスリストを作成する
    iplist = list(map(lambda t: ipv4adrset(t[0]), filter(lambda t: t[1] >= args.count, items.items())))

    # 設定中のブロックリスト
    blklst = get_blocklist_ufw()
    newips = list(map(lambda x: str(x), blklst))

    # 今回登場したblocklist候補を登録済でないものに絞る
    iplist = list(filter(lambda ip: ip not in blklst, iplist))
    iplist.sort(key = lambda x: x.ips)

    # -s/--search: 出現回数上位NUM件についてAbuseIPDBの悪質度を確認する
    # （この時点のiplistはログ由来の候補なので全件/32、str(x)がそのままIP文字列になる）。
    # BAN判定には使わない、New record表示に添えるだけの参考情報。
    # ホワイトリストIP（自分の固定IP等）は先に除いてから上位を選ぶ
    # （既に安全と分かっているものにAPI枠を無駄使いしないため）。
    abuse_info = {}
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
    # アップデートフラグの場合は before.rules を書き換えてufwをreload
    if args.update:
        set_blocklist_ufw(newips)

if __name__ == '__main__':
    main()
