# net_view

社内 LAN のセグメントを巡回して機器の状態を見る、監視ツールです。Python の標準ライブラリだけで動きます。
監視される機器に報告プログラム（net_agent）を入れると、その機器の中の状態（サービス・ログのエラー・ディスク・入れたソフトの脆弱性など）も1つの画面に集まります。

*A small LAN monitoring tool (Python standard library only). It sweeps the local segment, and optional agents on Windows / Linux / macOS report their internal state (services, log errors, disks, installed software and known vulnerabilities) to one dashboard. Japanese UI.*

> **注意: ブラウザ版の通信は暗号化されません。**
> ブラウザ版のログインは Basic 認証で、HTTPS ではありません。パスワードと画面の内容は平文で流れます。
> **社内 LAN の中だけで使ってください。** インターネットに直接公開しないでください。外から見る必要があるときは、VPN や認証付きのトンネルを前に置いてください。

![一覧画面](docs/screenshot_list.png)
<!-- 画像1: Windows 画面版（またはブラウザ版）の機器一覧。IP・機器名・MAC は伏せるか、例の値にした環境で撮る -->

## できること

- **巡回**: 自分のセグメントを定期的に（既定 10 分ごと）ping と ARP で巡回し、機器の応答・停止・新しく現れた機器を記録します。
- **機器の見分け**: MAC アドレスのメーカー名（IEEE の OUI 表）、NetBIOS 名、開いているポートから機器の種類を推定します。同じ IP で MAC が変わったとき（機器の交換）は設定を引き継ぎます。
- **異常の知らせ**: 常時動いている機器が止まったとき、新しい公開ポートが開いたときに知らせます（画面版はポップアップ、ブラウザ版はメール）。
- **機器の中の状態（net_agent を入れた機器）**: サービスや常駐の失敗、ログのエラー（週1回の点検）、負荷、ディスク、証明書の期限、入れたソフトと版を報告します。
- **脆弱性の照合**: OS・ソフトの版を endoflife.date（サポート終了）、米 CISA の KEV（悪用が確認された脆弱性）、OSV.dev（Linux の deb パッケージ、Python・npm のライブラリ）と照合します。
- **AI による要約（任意）**: 社内の OpenAI 互換サーバ、または OpenAI の API キーを置いたときだけ、異常の知らせに要約を付けます。外へ出す文面では機器名と IP を伏せます。

![機器の詳細](docs/screenshot_detail.png)
<!-- 画像2: net_agent を入れた機器の詳細画面（タブ: サービス・ログ・セキュリティの照合など） -->

## 構成

### 全体の形

```
 監視する側（1台）                                監視される側（任意・何台でも）
 ┌─────────────────────────────┐          ┌───────────────────────┐
 │ Windows 画面版  main.py      │          │ net_agent.py          │
 │   または                     │ ◀─────── │  （Windows / Linux /   │
 │ ブラウザ版  web/net_view_web │  TCP     │    macOS / Docker）    │
 │                              │  47654   │  常駐して1分ごとに報告 │
 │  共通の本体 netview/         │ ───────▶ │                       │
 │  履歴 DB netview.sqlite      │  UDP     └───────────────────────┘
 └─────────────────────────────┘  探索の応答
        │ ping / ARP / ポート確認（自分のセグメントだけ）
        ▼
   同じセグメントの機器（エージェントの無い機器も含む）
```

- 監視する側は、画面版とブラウザ版のどちらか1つを動かします。中身は同じ `netview/` パッケージで、同じ DB を同時に使わないよう二重起動を止めます。
- エージェントの無い機器も、巡回で生死・メーカー・機器名・開いているポートが分かります。エージェントを入れた機器だけ、中の状態まで見えます。
- エージェントは監視側を UDP のブロードキャストで探し、見つけた相手に TCP で JSON を送ります。監視側は名乗りを信用せず、送り元 IP から MAC を引いて機器を決めます。まだ巡回で見えていない機器や、監視しているセグメントの外からの報告は受け付けません。

### プログラム

| 場所 | 動く場所 | 役割 |
| --- | --- | --- |
| `main.py` | Windows（監視する側） | 画面版の入口。tkinter の画面で、普段は最小化して常駐し、異常のときに前面に出ます。`--show` で画面を出して起動 |
| `web/net_view_web.py` | Linux など（監視する側） | ブラウザ版の入口。画面なしで常駐し、`http://<IP>:47655/` で見ます。メールの通知はこちらだけ |
| `net_agent.py` | 監視される機器 | 報告プログラム。常駐し、サービス・コンテナ・負荷は1分ごと、入れたソフト・版・定期処理・ライブラリは30分ごとに集め直し、ログのエラーと証明書の期限は週1回点検します。`--install` で常駐を登録（Windows はタスクスケジューラ、Linux は systemd、macOS は launchd） |
| `agent_view_linux/agent_view.py` | Linux 機器（単独） | その機器だけの状態画面。報告はせず、127.0.0.1 で待ち受けて Cloudflare Tunnel と Access の先から見ます。収集は `net_agent.py` の部品を使います |

### 本体 `netview/` の部品

| ファイル | 役割 |
| --- | --- |
| `engine.py` | 巡回と状態判定。セグメントを掃引して ARP と合わせ、機器の生死・新しい機器・機器の交換（同じ IP で別 MAC）・新しく開いたポートを記録します。手動の初回調査では外部アドレスまでの経路も追います |
| `probe.py` | 実際にパケットを送る層（ping、TCP の接続確認、ARP、tracert、NetBIOS 名）。送る前に必ず範囲を確かめ、自分のセグメントと `trace_target` 以外へは送りません |
| `sysinfo.py` | OS のコマンドから、この機器のセグメントとゲートウェイを知ります。VPN 系のアダプタは除きます |
| `classify.py` | メーカー名・開いているポート・機器名から機器の種類を推定し、確度と根拠を返します |
| `oui.py` | MAC アドレスからメーカー名を引きます（`data/oui.csv`） |
| `receiver.py` | エージェントからの探索に答え、報告を受け取って DB に保存します |
| `store.py` | 履歴 DB（SQLite）。機器は MAC で識別するので、IP が変わっても同じ機器として追えます。応答の履歴、経路、エージェントの報告、変更の履歴、必須の印、分類を持ちます |
| `vuln.py` | 入れたソフトの版を、endoflife.date（サポート終了）・CISA KEV（悪用された脆弱性）・OSV.dev（deb、PyPI、npm）と照合します。取得は1日1回で、照合は手元に保存したデータだけで行います |
| `notify.py` | 異常と復旧をまとめてメールで知らせます。社内の AI、だめなら OpenAI に原因の見立てを頼みますが、AI が使えなくても事実だけのメールは送ります |
| `present.py` | 画面に依存しない表示の部品（画面版とブラウザ版で共通） |
| `ui.py` | 画面版（tkinter）の画面 |
| `web.py` / `webpage.py` | ブラウザ版の API と1枚の HTML。Basic 認証。書き込みの API は専用ヘッダと JSON を必須にして、別サイトからの操作を防ぎます |
| `runtime.py` | 対象セグメントの決定、定期巡回、ブラウザ版のログイン情報 |
| `settings.py` | 設定の既定値と、`netview.json` の読み込み |

### そのほか

| 場所 | 内容 |
| --- | --- |
| `tools/package_agents.py` | エージェントの配布物（`agent_win` / `agent_linux` / `agent_mac`）を作ります。コミットの版を埋め込み、Windows は PyInstaller で exe にします |
| `tools/install_agent_win.bat` ほか | 各 OS でエージェントを入れるスクリプトと説明 |
| `data/oui.csv` | MAC アドレスのメーカー表（IEEE が公開している一覧） |
| `tests/` | テスト（pytest） |

### 実行時にできるファイル（リポジトリには入れません）

`netview.json`（設定、任意）、`netview.sqlite`（履歴 DB、初回起動で作成）、`web_password.txt`・`smtp_password.txt`・`openai_key.txt`（秘密の情報）、`vuln_cache.json`（照合用のデータ）。エージェント側は `net_agent_metrics.json`・`net_agent_weekly.json`。

> macOS で画面版を動かす対応は、いまは `mac` ブランチにだけあります（`main` には入っていません）。

## 対応 OS

コードが OS ごとに何をしているかを元にした表です。

- ○: 対応（その OS 用の処理があり、そのために作ったもの）
- △: 条件つき（下の注を参照）
- ?: 未確認（コード上は動く道があるが、その使い方では試していない）
- ×: 非対応

### プログラムごと

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| 画面版 `main.py` | ○ | ? | △ `mac` ブランチのみ。エージェントの報告は受けない |
| ブラウザ版 `web/` | ?（常駐の雛形は systemd だけ） | ○ | ×（`mac` ブランチでは ?） |
| 報告エージェント `net_agent.py` | ○ | ○ | ○ |
| `agent_view_linux` | × | ○ | ×（Linux 以外では起動しない） |
| 導入スクリプト | `install_agent_win.bat`・`install_agent.ps1` | `install_agent.sh` | `install_agent_mac.sh`・`install_agent_mac.command` |

### net_agent が集めるもの

| 項目 | Windows | Linux | macOS |
| --- | --- | --- | --- |
| サービス | Windows のサービス | systemd | launchd |
| 定期処理 | タスクスケジューラ（Microsoft の標準のものは除く） | systemd のタイマー、cron | launchd、crontab |
| 入れたソフト | レジストリのアンインストール情報 | apt で入れたもの（Debian / Ubuntu 系だけ） | /Applications のアプリ、Homebrew |
| OS・ミドルの版 | ○ | ○ | ○ |
| ライブラリ（pip・npm） | ○ | ○ | ○ |
| Docker のコンテナ | ○（docker コマンドがあるとき） | ○（同） | ○（同） |
| 負荷（CPU・メモリ・ディスク・ネットワーク） | ○ | ○ | △ ディスクの使用時間は 0 と表示 |
| 証明書の期限 | 待ち受けポートと証明書ストア | 待ち受けポート | 待ち受けポート |
| ログのエラー（週1回） | イベントログ（Application・System） | journalctl | × |
| 常駐の登録 | タスクスケジューラ（5 分ごとに、落ちていたら立て直す） | systemd | launchd |

脆弱性の照合（監視する側で行う）は、サポート終了と CISA KEV がすべての OS、OSV.dev の版ごとの照合は Linux の deb パッケージと pip・npm のライブラリです。

## 必要なもの

- Python 3.8 以上（標準ライブラリのみ。外部パッケージは要りません）
- Windows 画面版: Windows 10 / 11
- ブラウザ版: Linux（`ping`、`arp` または `ip neigh`、`ip`、`traceroute`）

## 導入

### 1. 監視する側（どちらか一方）

**Windows 画面版**

```
python main.py          # 最小化して常駐します。画面を出して起動するときは --show
```

**Windows 画面版を exe にする**

> 下のコマンドは、まだ試していません。

Python 3.9（tkinter 入り）と PyInstaller 6.22.3 で作ります。動かすのに標準ライブラリ以外のパッケージは要りません。

```
python -m PyInstaller --onefile --noconfirm --windowed --name net_view main.py
```

- 配るのは `dist\net_view.exe` と、その隣に置く `data\oui.csv` です。
- `netview.json` は任意です（無ければ `netview/settings.py` の既定値）。`netview.sqlite` は初回の起動で作られるので、配りません。
- 起動すると最小化して常駐します。`--show` で画面を出して起動します。
- 自分で使っている `dist\` フォルダを、そのまま圧縮して配らないでください。実際の `netview.json` や `netview.sqlite` が入っています。

**ブラウザ版（Linux）**

```
python3 web/net_view_web.py
```

- 画面は `http://<機器の IP>:47655/` です。初回の起動でパスワードを作り、`web/web_password.txt` に保存します（ユーザー名は `admin`）。
- 常駐させるときは `web/net_view_web.service`（systemd の雛形）を使います。

### 2. 監視される側（任意: net_agent）

同じセグメントにある監視側を自動で見つけて、常駐して1分ごとに報告します。見つからないときは監視側の IP を指定します。

| OS | 導入 |
| --- | --- |
| Windows | 配布物（`tools/package_agents.py` で作成）を展開して `install.bat` を実行 |
| Linux | `sudo sh tools/install_agent.sh [監視側の IP]` |
| macOS | `sudo sh tools/install_agent_mac.sh [監視側の IP]` |

送る内容を確かめるだけなら `python net_agent.py --print`（送りません）。

### 使うポート

| ポート | 用途 |
| --- | --- |
| 47654 (UDP / TCP) | net_agent からの探索と報告 |
| 47655 (TCP) | ブラウザ版の画面 |
| 47653 (127.0.0.1) | 二重起動の防止 |

## 設定

設定ファイルが無くても動きます。変えたい項目だけ `netview.json`（実行するフォルダ）に書きます。

```json
{"interval_minutes": 10, "web_port": 47655, "exclude_networks": ["10.8.0.0/24"]}
```

項目の一覧と意味は [netview/settings.py](netview/settings.py) にあります。
パスワードや API キーは `netview.json` ではなく、`web_password.txt`・`smtp_password.txt`・`openai_key.txt` に置きます。これらと DB は `.gitignore` で除外しています。

## 外へ出る通信

- 巡回は自分のセグメントの中だけです。経路の調査は `trace_target`（既定 8.8.8.8）にだけ行います。
- 経路上の公開 IP の組織名を、`whois` コマンドがあるときだけ引きます。
- 脆弱性の照合で、1 日に 1 回 endoflife.date・www.cisa.gov・api.osv.dev へ HTTPS で取りに行きます。
- メールの通知と AI の要約は、設定したときだけ送ります。

## テスト

```
python -m pytest tests -q
```

## ライセンス

net_view は二重ライセンスです。どちらかを選んで使えます。

1. **GNU AGPL v3**（[LICENSE](LICENSE)）: 無償で使えます。改変したものを配布したり、ネットワーク越しに他の人に使わせたりするときは、そのソースコードを同じ AGPL v3 で公開する必要があります。
2. **商用ライセンス**: 自社の製品やサービスに組み込み、ソースコードを公開したくない場合は、株式会社オリエンタルアーツの商用ライセンスをご利用ください。

商用ライセンスのお問い合わせ: info@oarts.jp

Copyright (C) 2026 株式会社オリエンタルアーツ

*net_view is dual-licensed under the GNU AGPL v3 and a commercial license from Oriental Arts Co., Ltd. Use it freely under the AGPL v3, or contact info@oarts.jp for a commercial license if you want to embed it without the AGPL obligations.*
