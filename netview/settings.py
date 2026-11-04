"""設定。ファイルが無くても動く。変えたい項目だけ netview.json に書く。"""
import json
import os
from dataclasses import dataclass, field, fields
from typing import List


@dataclass
class Settings:
    interval_minutes: int = 10
    fail_threshold: int = 3          # 連続で何回応答がなければ「停止」とみなすか
    trace_target: str = "8.8.8.8"    # 初回調査で経路を追う外部アドレス（ここ以外へは追跡しない）
    db_path: str = "netview.sqlite"
    oui_path: str = os.path.join("data", "oui.csv")
    include_virtual: bool = False    # GW の無い仮想ネットワーク（Hyper-V/WSL 等）も監視する。自社環境用
    exclude_networks: List[str] = field(default_factory=list)   # 監視しないネットワーク(CIDR)。VPN 等
    auto_popup: bool = True        # 異常になったとき最小化を解除して知らせる
    retain_days: int = 90
    always_on_ratio: float = 0.9     # 稼働率がこれ以上の機器だけ「常時稼働」として異常を知らせる
    agent_listen: bool = True        # 導入した機器の報告プログラム（net_agent）からの報告を受け取る
    agent_port: int = 47654          # 報告の受信ポート（UDP: 探索、TCP: 報告）
    web_bind: str = "0.0.0.0"        # ブラウザ画面（net_view_web）が待ち受けるアドレス
    web_port: int = 47655            # ブラウザ画面のポート
    web_user: str = "admin"          # ブラウザ画面にログインする名前
    web_password: str = ""           # 空なら、初回起動時に作って web_password.txt に保存する
    notify_enabled: bool = False     # 異常と復旧をメールで知らせる（ブラウザ版のみ）
    notify_to: str = ""
    notify_from: str = ""            # 空なら smtp_user
    notify_link: str = ""            # メールに載せる画面のアドレス
    notify_hold_minutes: int = 3     # 異常がこの時間続いてから知らせる（一瞬の途切れで送らない）
    notify_min_interval_minutes: int = 5
    smtp_host: str = "smtp.gmail.com"   # SSL。パスワードは smtp_password.txt（本人だけが読める権限）に置く
    smtp_port: int = 465
    smtp_user: str = ""
    ai_endpoints: List[dict] = field(default_factory=list)   # [{"url","model","key_file"}] OpenAI 互換。先に書いたものから試す
    openai_model: str = "gpt-4o-mini"   # openai_key.txt があるときだけ、社内 AI がだめな場合に使う


def load(base_dir: str) -> Settings:
    s = Settings()
    path = os.path.join(base_dir, "netview.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        known = {fl.name for fl in fields(Settings)}
        for k, v in data.items():
            if k in known:
                setattr(s, k, v)
    s.db_path = os.path.join(base_dir, s.db_path) if not os.path.isabs(s.db_path) else s.db_path
    s.oui_path = os.path.join(base_dir, s.oui_path) if not os.path.isabs(s.oui_path) else s.oui_path
    return s
