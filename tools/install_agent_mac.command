#!/bin/sh
# Finder でダブルクリックして導入する（ターミナルが開き、管理者のパスワードを聞かれる）。
cd "$(dirname "$0")" || exit 1
sudo sh ./install.sh "$@"
echo
printf "Enter キーで閉じます"
read _
