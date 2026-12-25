# blokset.py

## コマンド概要
メールサーバーログから不正ログイン履歴を収集して
対象IPアドレスをブロックリスト（ipset）に追加する

> 2026-12-23 にブロックリストを ipset へ移行した。旧 blockset.py は廃止（実行するとエラーで止まる）。blockset2.py を使うこと。

## 使用環境
- ubuntu20.04LTS ufw 環境
## 検査対象ログファイル（メールサーバーログ）
- /var/log/mail.log
- コマンドライン引数でログファイル名を渡す(*.gz対応)
## 対象ブロックリスト（2026-12-23〜 ipset 方式）
- 正本: `/etc/ufw/blocklist.csv`（`cidr,added,last_block`、root:root 0640）。added は登録日、last_block は最後に DROP した日時（来ていなければ空）
- ipset 集合 `blocklist`（hash:net）。ufw 起動時に `/etc/ufw/before.init` が正本を読み込む
- `/etc/ufw/before.rules` の `blacklist-ipset-S`〜`blacklist-ipset-E` 区間には、集合を参照する次の2行だけを置く
```
-A ufw-before-input -m set --match-set blocklist src -j auto-blocklist
-A DOCKER-USER -m set --match-set blocklist src -j docker-blocklist
```
- 更新（`-u` `-a` `-r` `-y` など）では、正本を書き換えてから `ipset restore` + `swap` で集合を入れ替える。ufw reload はしない
- 更新後の件数が0件、または半分未満になる場合は、取り違えとみなして中止する
- ホワイトリストは従来どおり before.rules（区間の外にある ACCEPT 行）で管理する
- 集合と正本がずれたとき（`-k` で警告が出る）は `sudo /etc/ufw/before.init start` で読み込み直す
## 主な機能
- メールサーバーログから不正ログインの痕跡を収集(SASL Login Fail など)、
指定回数以上アクセスがあった場合ファイヤーウォールのブロックリストに追加する
- ブロックリストを解析して、指定したネットマスクに該当する不正IPアドレスが
多い場合ネットマスクごとブロックリストに追加する
- 他の手段で個別に入手した不正アクセスIPアドレスを個別にブロックリスト対象として
追加する
- 指定したIPアドレスが現在ブロック対象になっているかを確認する（blockset2.pyのみ、下記参照）

## ブロック状況の確認（blockset2.py `-k` / `--check`）
指定したIPアドレスが現在のブロックリストでブロック対象になっているかを確認し、
ブロックエントリー数と合わせて表示する。ログの走査やブロックリストの更新は行わない参照専用の操作。
blocklist.csv と before.rules を読むためroot権限で実行すること。

```
$ sudo ./blockset2.py -k 1.2.3.4 5.6.7.89 5.6.0.0/16 8.8.8.8 203.0.113.5
1.2.3.4 : BLOCKED by 1.2.3.4
5.6.7.89 : BLOCKED by 5.6.7.0/24
5.6.0.0/16 : not blocked
8.8.8.8 : not blocked
203.0.113.5 : not blocked (whitelist)
block entries : 3
```

- IPアドレスは複数指定でき、CIDR表記（例: `5.6.0.0/16`）も使える
- `/24` などネットワーク単位のエントリーに含まれるアドレスもブロック済みと判定し、該当したエントリーを表示する
- 判定は、エントリーが指定範囲を丸ごと含む場合だけ `BLOCKED` とする（一部だけ重なる場合は `not blocked`）
- ホワイトリスト（before.rulesのblacklist-ipset区間外にあるACCEPT行）に登録されているアドレスには `(whitelist)` を付ける
- `block entries` はブロックリスト（`/etc/ufw/blocklist.csv`）のエントリー数。ipset 集合の件数と一致しなければ警告を出す
- 終了コード: 全件ブロック済みなら0、未ブロックが1件でもあれば1、IPアドレスの形式が不正なら2

## 最終ブロック日時の更新（`-t`）と解除（`-y`）
- `-t`: `/var/log/ufw.log*` の DROP の記録（`[BLOCKLIST]`、`[UFW DOCKER]`）から last_block を更新する。ipset は変えない。`deploy/00blockset` を `/etc/cron.daily/` に置いて毎日実行する
- `-y [DAYS]`: 登録日と最終ブロック日時の新しい方から DAYS 日以上（既定30日）たったエントリを古い順に示し、確認後に解除する。AbuseIPDB は使わない
- `-m NUM`: `-y` で1回に解除する上限（既定300件）
- 提示だけなら `-n -y 30`。`-yn` とは書けない（n を日数として読むため）
- `deploy/before.init` と `deploy/ufw_effectiveness` は、CSV を読めるようにした `/etc` 側の設定
