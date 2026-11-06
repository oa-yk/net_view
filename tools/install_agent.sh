#!/bin/sh
# net_agent を Linux に常駐させる。net_agent.py と同じフォルダに置いて、root で実行する。
#   sudo sh install_agent.sh [監視サーバのIP]    例: sudo sh install_agent.sh 192.0.2.10
set -e
here="$(cd "$(dirname "$0")" && pwd)"
monitor="${1:-}"
[ "$(id -u)" -eq 0 ] || { echo "root で実行してください（sudo sh $0 ...）" >&2; exit 1; }
[ -f "$here/net_agent.py" ] || { echo "net_agent.py が同じフォルダにありません" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 がありません" >&2; exit 1; }
mkdir -p /opt/net_agent
cp "$here/net_agent.py" /opt/net_agent/net_agent.py
if [ -n "$monitor" ]; then
  python3 /opt/net_agent/net_agent.py --install --monitor "$monitor"
else
  python3 /opt/net_agent/net_agent.py --install
fi
sleep 3
systemctl is-active net_agent
