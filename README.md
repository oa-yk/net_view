# net_view

社内 LAN のネットワーク監視と、機器の中の状態の監視、脆弱性の検知を行うツールです。Python の標準ライブラリだけで動きます。
製品は「ネットワーク監視」「脆弱性検知」「攻撃検知」の3つの機能で構成し、このリポジトリはそのうちネットワーク監視と脆弱性検知を受け持ちます。攻撃検知は別のプログラム sec_watch が受け持ち、いまテスト中です（後日、別に公開します）。

*A small LAN monitoring tool (Python standard library only). It sweeps the local segment, optional agents on Windows / Linux / macOS report their internal state (services, log errors, disks, installed software), and the browser edition matches that software against end-of-life data, CISA KEV and OSV.dev. Attack detection is provided by a separate program, sec_watch, which is still being tested and will be published separately. Japanese UI.*

> **注意: ブラウザ版の通信は暗号化されません。**
> ブラウザ版のログインは Basic 認証で、HTTPS ではありません。パスワードと画面の内容は平文で流れます。
> **社内 LAN の中だけで使ってください。** インターネットに直接公開しないでください。外から見る必要があるときは、VPN や認証付きのトンネルを前に置いてください。

![一覧画面](docs/screenshot_list.png)

## 機能

| 機能 | 内容 | 受け持つプログラム |
| --- | --- | --- |
| ネットワーク監視 | 自分のセグメントを定期的に（既定 10 分ごと）ping と ARP で巡回し、機器の応答・停止・新しく現れた機器・機器の交換（同じ IP で別の MAC）を記録します。MAC のメーカー名・NetBIOS 名・開いているポートから機器の種類を推定し、新しく開いたポートは 7 日間、注意として出します。常時動いている機器が止まったら知らせます（画面版は画面を前に出し、ブラウザ版はメール）。 | net_view（画面版）、net_view_web（ブラウザ版） |
| 機器の中の監視 | 監視される機器に入れたプログラムが、サービスや常駐の失敗、ログのエラー（週1回）、負荷、ディスク、証明書の期限、入れたソフトと版を集めます。 | net_agent（集めて報告）、agent_view（その機器だけの画面） |
| 脆弱性検知 | net_agent が報告した OS・ソフト・ライブラリの版を、endoflife.date（サポート終了）、米 CISA の KEV（悪用が確認された脆弱性）、OSV.dev（Debian・Ubuntu の deb パッケージ、pip・npm のライブラリ）と照合します。 | net_view_web（ブラウザ版）、agent_view |
| 🟡 攻撃検知 | sec_watch が受け持ちます。**テスト中で、このリポジトリには入っていません。** テストが終わり次第、別に公開します。 | 🟡 sec_watch（テスト中・後日公開） |

- 画面版（net_view）は、エージェントを入れずに外からネットワークを監視するためのものです（エージェント不要の外部監視）。net_agent の報告の受け取りと脆弱性の照合は対象外です。照合はブラウザ版と agent_view だけです。
- AI による要約（任意）: ブラウザ版のメールの通知に、社内の OpenAI 互換サーバ、または OpenAI の API キーを置いたときだけ、要約を付けます。外へ出す文面では機器名と IP を伏せます。

## 機能と OS の対応

表の OS は、そのプログラムを動かす機器の OS です。

- ○: 対応（その OS 用の処理があり、そのために作ったもの）
- △: 条件つき（注を参照）
- ×: 非対応
- 🟡: テスト中で後日公開（このリポジトリには入っていません）

| 機能 | プログラム | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| ネットワーク監視 | net_view（画面版） | ○ | × | △ `mac` ブランチのみ |
| ネットワーク監視 | net_view_web（ブラウザ版） | ○ | ○ | ○ |
| 機器の中の監視 | net_agent | ○ | ○ | ○ |
| 機器の中の監視 | agent_view | × | ○ | × |
| 脆弱性検知 | net_view_web（ブラウザ版） | ○ | ○ | ○ |
| 脆弱性検知 | agent_view | × | ○ | × |
| 🟡 攻撃検知 | 🟡 sec_watch（テスト中・後日公開） | 🟡 追記予定 | 🟡 追記予定 | 🟡 追記予定 |

脆弱性検知の対象（net_agent を入れた機器）の OS ごとの違い:

| 照合 | Windows | Linux | macOS |
| --- | --- | --- | --- |
| サポート終了（endoflife.date） | ○ | ○ | ○ |
| 悪用された脆弱性（CISA KEV） | ○ | ○ | ○ |
| 版ごとの脆弱性（OSV.dev） | pip・npm のライブラリだけ | deb パッケージ（Debian・Ubuntu）と pip・npm | pip・npm のライブラリだけ |

## プログラムの名前

| 名前 | ファイル | 動かす機器 | 常駐の名前 |
| --- | --- | --- | --- |
| net_view（画面版） | `main.py`（exe にすると `net_view.exe`） | 監視する PC（Windows）。エージェント不要の外部監視 | なし（起動すると最小化して動き続ける） |
| net_view_web（ブラウザ版） | `web/net_view_web.py` | 監視する機器（Linux・Windows・macOS） | Linux は systemd の `net_view_web`（雛形 `web/net_view_web.service`）。Windows・macOS は登録の仕組みを用意していません |
| net_agent | `net_agent.py`（Windows は `net_agent.exe`） | 監視される機器（何台でも） | `net_agent`（Windows はタスクスケジューラ、Linux は systemd、macOS は launchd） |
| agent_view | `agent_view_linux/agent_view.py` | 単独で見たい Linux 機器 | systemd の `agent_view` |
| 🟡 sec_watch（テスト中・後日公開） | 追記予定 | 追記予定 | 追記予定 |

監視する側は net_view と net_view_web のどちらか1つを動かします（同じ機器で両方は動きません）。

## インストールと起動

### net_view（画面版・Windows）

Python で動かす:

```
python main.py          # 最小化して起動
python main.py --show   # 画面を出して起動
```

exe にする（このコマンドは、まだ試していません）。Python 3.9（tkinter 入り）と PyInstaller 6.22.3 で作ります。

```
python -m PyInstaller --onefile --noconfirm --windowed --name net_view main.py
```

- 配るのは `dist\net_view.exe` と、その隣に置く `data\oui.csv` です。起動のしかたは `main.py` と同じです（`net_view.exe --show`）。
- `netview.json` は任意です（無ければ既定値）。`netview.sqlite` は初回の起動で exe の隣に作られます。
- 自分で使っている `dist\` フォルダを、そのまま圧縮して配らないでください。実際の `netview.json` や `netview.sqlite` が入っています。
- ログオン時の自動起動は、プログラムでは登録しません。

### net_view_web（ブラウザ版・Linux / Windows / macOS）

起動:

```
python3 web/net_view_web.py
```

- Windows では `python web\net_view_web.py` で起動します。
- 画面は `http://<機器の IP>:47655/` です。初回の起動でパスワードを作り、`web/web_password.txt` に保存します（ユーザー名は `admin`）。
- メールの通知の確認: `python3 web/net_view_web.py --notify-test`

常駐させる（Linux・systemd）:

1. `web/net_view_web.service` を `/etc/systemd/system/net_view_web.service` に写し、`%USER%` を動かすユーザー名に、`%DIR%` を net_view を置いたフォルダに書き換えます。
2. 次を実行します。

```
sudo systemctl daemon-reload
sudo systemctl enable --now net_view_web
systemctl status net_view_web
```

### net_agent（監視される機器）

インストールすると常駐し、同じセグメントの監視側（ブラウザ版）を自動で見つけて、1分ごとに報告します。見つからないときは、監視側の IP を指定します。

まず、git の作業フォルダで配布物を作ります（Windows 用は PyInstaller が要ります）。

```
python tools/package_agents.py win      # agent_win/net_agent_win.zip
python tools/package_agents.py linux    # agent_linux/net_agent_linux.tar.gz
python tools/package_agents.py mac      # agent_mac/net_agent_mac.tar.gz
```

**Windows**

1. `net_agent_win.zip` を監視される PC で展開します（`net_agent.exe`、`install.bat`、`README.txt`）。
2. 監視側の IP を指定するときは、同じフォルダに `monitor.txt`（IP を1行）を置きます。
3. `install.bat` をダブルクリックします（管理者の確認が出ます）。
   - `C:\ProgramData\net_agent\net_agent.exe` に写し、タスクスケジューラに `net_agent` を登録して（SYSTEM で、5 分ごとに確かめて落ちていれば立て直す）、1回目の報告を送ります。結果は同じフォルダの `install.log` に残ります。
4. 確認: `schtasks /Query /TN net_agent /FO LIST`。今すぐ起動するときは `schtasks /Run /TN net_agent`。

**Linux**

```
tar xzf net_agent_linux.tar.gz
cd net_agent_linux
sudo sh install.sh [監視側の IP]
```

- `/opt/net_agent/net_agent.py` に写し、systemd に `net_agent.service` を登録して起動します。python3 が要ります。
- 確認: `systemctl status net_agent`、ログは `journalctl -u net_agent`。

**macOS**

```
tar xzf net_agent_mac.tar.gz
cd net_agent_mac
sudo sh install.sh [監視側の IP]
```

- Finder で `install.command` をダブルクリックしても同じです（管理者のパスワードを聞かれます）。
- `/usr/local/net_agent/net_agent.py` に写し、launchd に `net_agent`（`/Library/LaunchDaemons/net_agent.plist`）を登録して起動します。
- python3 が要ります。開発ツールが無い Mac では、先に `xcode-select --install` を実行します。
- 確認: `sudo launchctl print system/net_agent`、ログは `/var/log/net_agent.log`。

**インストールせずに試す（各 OS 共通）**

```
python net_agent.py --print               # 集めた内容を表示するだけ（送りません）
python net_agent.py [--monitor 監視側の IP] # 1回だけ報告する
```

### agent_view（単独の Linux 機器）

報告はせず、その機器だけの状態（脆弱性の照合を含む）をブラウザで見ます。127.0.0.1 でだけ待ち受け、外からは Cloudflare Tunnel と Access を通して見ます。Cloudflare 側の準備は [agent_view_linux/README.md](agent_view_linux/README.md) にあります。

```
sudo mkdir -p /opt/agent_view
sudo cp net_agent.py agent_view_linux/agent_view.py netview/vuln.py /opt/agent_view/
sudo python3 /opt/agent_view/agent_view.py --install --team <チーム名> --aud <AUD タグ> [--port 47656]
systemctl is-active agent_view
```

- systemd に `agent_view.service` を登録して起動します。
- 動作確認だけなら `python3 agent_view.py --no-access-check` を動かし、機器の中で `curl http://127.0.0.1:47656/` を見ます（登録には使えません）。

### 🟡 sec_watch（攻撃検知・テスト中）

テストが終わり、公開の準備ができたら追記します。

![機器の詳細](docs/screenshot_detail.png)

## 必要なもの

- Python 3.8 以上（標準ライブラリのみ。外部パッケージは要りません）
- net_view（画面版）: Windows 10 / 11
- net_view_web（ブラウザ版）: Linux（`ping`、`arp` または `ip neigh`、`ip`、`traceroute`）、Windows、macOS

## 使うポート

| ポート | 用途 |
| --- | --- |
| 47654 (UDP / TCP) | net_agent からの探索と報告（ブラウザ版） |
| 47655 (TCP) | ブラウザ版の画面 |
| 47656 (TCP, 127.0.0.1) | agent_view の画面 |
| 47653 / 24655 / 24656 (127.0.0.1) | 二重起動の防止（監視側 / net_agent / agent_view） |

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

- 監視する側は、画面版とブラウザ版のどちらか1つを動かします。net_agent の報告を受けるのはブラウザ版です（画面版はエージェント不要の外部監視です）。中身は同じ `netview/` パッケージで、同じ DB を同時に使わないよう二重起動を止めます。
- エージェントの無い機器も、巡回で生死・メーカー・機器名・開いているポートが分かります。エージェントを入れた機器だけ、中の状態まで見えます。
- エージェントは監視側を UDP のブロードキャストで探し、見つけた相手に TCP で JSON を送ります。監視側は名乗りを信用せず、送り元 IP から MAC を引いて機器を決めます。まだ巡回で見えていない機器や、監視しているセグメントの外からの報告は受け付けません。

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

## net_agent が集めるもの（OS ごと）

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
