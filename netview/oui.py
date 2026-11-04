"""MACアドレス → メーカー名。IEEE の oui.csv を読む。"""
import csv
import os
from typing import Dict, Optional


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def is_random(mac: str) -> bool:
    """ローカル管理ビットが立っている MAC（スマホ等のランダム MAC）。"""
    try:
        return bool(int(normalize_mac(mac).split(":")[0], 16) & 0x02)
    except ValueError:
        return False


# 仮想NICに割り当てられる MAC の先頭3バイト（仮想化製品ごとに固定）
VIRTUAL_PREFIXES = {
    "00:15:5d": "Hyper-V", "00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM", "00:16:3e": "Xen",
}


def virtual_platform(mac: str) -> Optional[str]:
    return VIRTUAL_PREFIXES.get(normalize_mac(mac)[:8])


class OuiDb:
    def __init__(self, table: Dict[str, str]):
        self.table = table

    @classmethod
    def load(cls, path: str) -> "OuiDb":
        table = {}
        if not os.path.exists(path):
            return cls(table)
        with open(path, encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                key = (row.get("Assignment") or "").strip().upper()
                name = (row.get("Organization Name") or "").strip()
                if key and name:
                    table[key] = name
        return cls(table)

    def vendor(self, mac: str) -> Optional[str]:
        """MA-S(9桁)・MA-M(7桁)・MA-L(6桁)の順に長い一致を優先する。"""
        if is_random(mac):
            return None
        hexs = normalize_mac(mac).replace(":", "").upper()
        for n in (9, 7, 6):
            name = self.table.get(hexs[:n])
            if name:
                return name
        return None
