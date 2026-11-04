# net_view ブラウザ版（Linux などの常駐用）

画面を持たない機器で動かし、ブラウザから見る版です。Windows の画面版（上の階層の `main.py` / `net_view.exe`）とは別の入口で、
巡回・保存・報告の受信は同じ `netview` パッケージを使います。Windows の画面版はそのまま動きます。

| 入口 | 用途 | 設定と DB の置き場所 |
| --- | --- | --- |
| `../main.py`（`net_view.exe`） | Windows の画面版 | exe（または main.py）と同じフォルダ |
| `net_view_web.py`（この版） | Linux などで常駐、ブラウザで見る | このフォルダ、または環境変数 `NETVIEW_HOME` |
| `../net_agent.py` | 監視される側の機器に入れる報告プログラム | （別） |

## 動かす機器に置くもの

```
net_view/
  netview/            ← パッケージ全体（上の階層の netview フォルダ）
  web/net_view_web.py ← この版の入口
  web/data/oui.csv    ← メーカー名の表（無くても動く）
  web/netview.json    ← 変えたい設定だけ（任意）
```

必要なコマンド（Linux）: `ping`、`arp`（無ければ `ip neigh` を使う）、`ip`、`traceroute`（初回調査だけ）。Python 3.8 以上。標準ライブラリのみ。

## 設定（netview.json の例）

```json
{"web_bind": "0.0.0.0", "web_port": 47655, "web_user": "admin"}
```

- `web_password` を空にすると、初回の起動で作って `web_password.txt`（本人だけが読める権限）に保存します。
- ログインは Basic 認証です。通信は暗号化されないので、社内のネットワーク内での利用が前提です。
- 画面は `http://<機器の IP>:47655/`、エージェントの報告は UDP/TCP 47654 で受けます。

## 起動

```
python3 web/net_view_web.py
```

常駐させるときは `net_view_web.service`（systemd の雛形）を使います。
Windows の画面版と同じ DB を同時に使わないよう、二重起動は止めます（ローカルポート 47653）。
