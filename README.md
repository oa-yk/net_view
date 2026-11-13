# net_view

自分のセグメントを巡回して機器の状態を見る、Python 標準ライブラリのみの監視ツール。

| 場所 | 内容 |
| --- | --- |
| `main.py` / `net_view.exe` | Windows の画面版（tkinter）。普段は最小化して常駐 |
| `web/` | ブラウザ版。Linux などで画面なしに常駐し、ブラウザで見る（`web/README.md`） |
| `net_agent.py` / `net_agent.exe` | 監視される機器に入れる報告プログラム（Windows / Linux / Docker） |
| `agent_view_linux/` | Linux 機器の中だけの状態画面（報告はせず、Cloudflare Tunnel 経由で見る）。`net_agent` とは別のアプリ（`agent_view_linux/README.md`） |
| `netview/` | 上の2つが共有する本体（巡回・保存・受信・表示用の部品） |
| `tests/` | テスト（`python -m pytest tests -q`） |
