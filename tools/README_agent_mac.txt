net_agent (macOS) の導入手順

必要なもの: macOS、python3（開発ツール入りの /usr/bin/python3 か Homebrew の python3）、管理者権限

1. このフォルダごと Mac に置く（net_agent.py と install.sh を同じフォルダに）
2. ターミナルで、このフォルダへ移動して次を実行する（監視サーバの IP は省略可。省略すると同じセグメントから自動で探す）

     sudo sh install.sh
     sudo sh install.sh 192.0.2.10

   Finder から入れるときは install.command をダブルクリック（開けないときは、右クリック→開く）。
   （「開発ツールがありません」と出たら、先に xcode-select --install）
3. 最後に state = running と出れば成功。以後は起動時に自動で上がり、異常終了しても立て直す。

状態を見る:  sudo launchctl print system/net_agent
ログを見る:  tail -n 20 /var/log/net_agent.log
外す:        sudo launchctl bootout system/net_agent
             sudo rm /Library/LaunchDaemons/net_agent.plist
             sudo rm -r /usr/local/net_agent

macOS では測れないもの: ディスクの使用時間（0 と表示される）、ログのエラー集計。
