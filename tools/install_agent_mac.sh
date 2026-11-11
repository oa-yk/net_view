#!/bin/sh
# net_agent を macOS に常駐させる（launchd）。net_agent.py と同じフォルダに置いて、管理者で実行する。
#   sudo sh install.sh [監視サーバのIP]    例: sudo sh install.sh 192.0.2.10
set -e
here="$(cd "$(dirname "$0")" && pwd)"
monitor="${1:-}"
[ "$(uname)" = "Darwin" ] || { echo "これは macOS 用です" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "管理者で実行してください（sudo sh $0 ...）" >&2; exit 1; }
[ -f "$here/net_agent.py" ] || { echo "net_agent.py が同じフォルダにありません" >&2; exit 1; }
py="$(command -v python3 || true)"
[ -n "$py" ] || { echo "python3 がありません" >&2; exit 1; }
# /usr/bin/python3 は、開発ツールが無いと導入の確認画面を出すだけの見せかけ
if [ "$py" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
  echo "開発ツールがありません。先に  xcode-select --install  を実行してください" >&2
  exit 1
fi
mkdir -p /usr/local/net_agent
cp "$here/net_agent.py" /usr/local/net_agent/net_agent.py
"$py" /usr/local/net_agent/net_agent.py --install ${monitor:+--monitor "$monitor"}
sleep 5
launchctl print system/net_agent 2>/dev/null | grep -E "^\s*(state|pid|last exit code) =" || echo "状態を取得できませんでした"
echo "--- 直近のログ (/var/log/net_agent.log)"
tail -n 5 /var/log/net_agent.log 2>/dev/null || true
