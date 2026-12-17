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

| 場所 | 内容 |
| --- | --- |
| `main.py` | Windows の画面版（tkinter）。普段は最小化して常駐 |
| `web/` | ブラウザ版。Linux などで画面なしに常駐し、ブラウザで見る（[web/README.md](web/README.md)） |
| `net_agent.py` | 監視される機器に入れる報告プログラム（Windows / Linux / macOS / Docker） |
| `agent_view_linux/` | Linux 機器の中だけの状態画面。報告はせず、Cloudflare Tunnel 経由で見る（[agent_view_linux/README.md](agent_view_linux/README.md)） |
| `netview/` | 上の版が共有する本体（巡回・保存・受信・表示の部品） |
| `tools/` | 報告プログラムの導入スクリプトと配布物の作成 |
| `data/oui.csv` | MAC アドレスのメーカー表（IEEE が公開している一覧） |
| `tests/` | テスト |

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

<!-- 要記入: net_view.exe の作り方（PyInstaller のコマンド）を載せるかどうか -->

**ブラウザ版（Linux）**

```
python3 web/net_view_web.py
```

- 画面は `http://<機器の IP>:47655/` です。初回の起動でパスワードを作り、`web/web_password.txt` に保存します（ユーザー名は `admin`）。
- 常駐させるときは `web/net_view_web.service`（systemd の雛形）を使います。

### 2. 監視される側（任意: net_agent）

同じセグメントにある監視側を自動で見つけて、30 分ごとに報告します。見つからないときは監視側の IP を指定します。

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
