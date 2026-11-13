# agent_view_linux — この Linux 機器だけの状態を、ブラウザで見る画面

`net_agent`（監視される機器から net_view へ報告する）とは**別のアプリ**です。報告はせず、その機器の中だけで完結します。
VPN を張らずに、VPS などの動作を確認する用途です。

| | `net_agent.py` | `agent_view_linux/agent_view.py`（これ） |
| --- | --- | --- |
| 役割 | 機器の状態を集めて net_view へ送る | 機器の状態を集めて、その機器の画面に出す |
| 見る場所 | net_view の画面（他の機器と並ぶ） | その機器だけの画面（ブラウザ） |
| ネットワーク | 同じセグメントへ報告 | 127.0.0.1 だけで待ち受け。外へは Cloudflare Tunnel |

収集の部品は `net_agent.py` をそのまま使います（同じフォルダ、または1つ上のフォルダに置く）。標準ライブラリのみ、Python 3.8 以降。

```
ブラウザ ──HTTPS──> Cloudflare（Access でログイン）──Tunnel──> cloudflared ──> agent_view（127.0.0.1:47656）
```

- 127.0.0.1 でしか待ち受けません（外向きのアドレスには結べません）。機器のポートは何も開けません。
- 読むだけの画面です（GET 以外は 405）。操作・設定変更はできません。
- **Cloudflare Access が付ける JWT（`Cf-Access-Jwt-Assertion`）を、自分で検証します**（署名・期限・発行元・AUD）。
  ヘッダの有無だけでは、Access を外したときに誰でも偽のヘッダを付けて入れてしまうためです。
  検証できない要求は 403 で拒否します。Access を掛け忘れても素通しにはなりません。
- 公開鍵は `https://<チーム名>.cloudflareaccess.com/cdn-cgi/access/certs` から取ります（外向きの HTTPS が通ること）。取れないときは全て拒否します。
- 画面の内容（ホスト名・サービス名・パッケージ名など）は Cloudflare を通ります。

## 1. Cloudflare 側（ご自身で）

1. Zero Trust の**チーム名**（`<チーム名>.cloudflareaccess.com` の部分）を控える。
2. トンネルに新しい公開ホスト名を追加し、転送先を `http://127.0.0.1:47656` にする（既存のトンネルがあれば、それに足す）。
3. Zero Trust > Access > Applications で、そのホスト名を Self-hosted のアプリとして登録し、**許可するメールアドレスだけ**を Allow にする。ホスト名全体に掛ける。
4. 登録したアプリの **Application Audience (AUD) Tag** を控える。

## 2. 機器に置く（root）

```
sudo mkdir -p /opt/agent_view
sudo cp net_agent.py agent_view_linux/agent_view.py netview/vuln.py /opt/agent_view/
sudo python3 /opt/agent_view/agent_view.py --install --team <チーム名> --aud <AUD タグ> [--port 47656]
systemctl is-active agent_view
```

- 3つのファイル（`net_agent.py`、`agent_view.py`、`vuln.py`）は同じフォルダに置きます。更新するときも、全て置き換えます（古い `net_agent.py` のままだと、起動後に落ちて再起動を繰り返します）。
- 同じ機器で `net_agent` も動かすときは、**別のフォルダ**に置いてください（履歴ファイルを共有して書き込みが競合するため）。
- `--team` と `--aud` は必須です（無いと、登録の前に止まります）。
- 動作確認だけ（Access の検証を外す。機器の中の curl で見る場合）:
  `python3 agent_view.py --no-access-check` を動かし、`curl http://127.0.0.1:47656/` を見ます。**登録（`--install`）には使えません。**
- 二重起動は止めます（ローカルポート 24656。net_agent の 24655 とは別なので、同じ機器で両方動かせます）。

## 3. 確認

- 公開ホスト名をブラウザで開き、ログインしたあとに画面が出ること。
- シークレットウィンドウ（未ログイン）では、Access のログイン画面になり、画面は出ないこと。
- 機器の中で `curl -H 'Cf-Access-Jwt-Assertion: x' http://127.0.0.1:47656/` が 403 になること。

## セキュリティの照合（サポート終了・悪用された脆弱性）

net_view と同じ照合を、この機器の中で行います（`vuln.py`）。

- **サポート終了**: endoflife.date のデータと、OS・ミドル・入れたソフトの版を照合します。終了済みと、180日以内に終了するものを出します。
- **要確認**: 米 CISA の KEV（悪用が確認された脆弱性）のうち、直近120日に追加されたものと製品名が一致したものを出します。
  製品名が一致しただけで、版が該当すると断定するものではありません。
- **データの取得**: 機器から `endoflife.date` と `www.cisa.gov` へ、**外向きの HTTPS（443）を1日に1回**だけ出します。
  取得したものは `vuln_cache.json`（この `agent_view.py` と同じフォルダ）に保存し、照合は保存したデータだけで行います。
  取れないときは前の内容を残し、画面に「まだ取得できていません」と出ます（空を「問題なし」と読み違えないため）。
- `vuln.py` を置かなければ、照合の欄は出ません（ほかの表示は変わりません）。
- 配布元（OS）が修正を続けているパッケージは、上流が終了していても警告ではなく「要確認」の扱いです（net_view と同じ）。

## 画面に出る内容

セキュリティの照合、負荷（いま・24時間の平均と最大）、サービス、コンテナ、定期処理、証明書の期限、ログのエラー（週1回の点検）、バージョン、入れたソフト。
測定が5分以上更新されていないときは、画面の上に警告が出ます（動作が止まっている目印）。

履歴・点検結果のファイル（`net_agent_metrics.json`、`net_agent_weekly.json`）は、`net_agent.py` と同じフォルダに作られます。

## テスト

```
python -m pytest tests/test_agent_view.py -q
```
