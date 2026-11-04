"""機器の種類の推定。メーカー名・開いているポート・機器名の3つを点数で合算する。

種類は断定せず、確度（高/中/低）と根拠を一緒に返す。
"""
import re
from dataclasses import dataclass
from typing import List, Optional

KINDS = ("router", "ap", "printer", "pc", "iot", "vm", "unknown")

# (メーカー名に含まれる語, 種類, 点数)。複数の種類を作るメーカーは点数を分ける。
VENDOR_RULES = [
    ("brother", "printer", 3), ("ricoh", "printer", 3), ("kyocera", "printer", 3),
    ("konica", "printer", 3), ("lexmark", "printer", 3), ("xerox", "printer", 3),
    ("fujifilm business", "printer", 3), ("oki ", "printer", 3), ("toshiba tec", "printer", 3),
    ("seiko epson", "printer", 2), ("epson", "printer", 2), ("canon", "printer", 2),
    ("hewlett", "printer", 1), ("hewlett", "pc", 1), ("hp inc", "printer", 1), ("hp inc", "pc", 1),
    ("buffalo", "ap", 3), ("nec platforms", "ap", 3), ("aruba", "ap", 3), ("ruckus", "ap", 3),
    ("ubiquiti", "ap", 3), ("tp-link", "ap", 2), ("meraki", "ap", 3), ("elecom", "ap", 2),
    ("i-o data", "ap", 2), ("netgear", "ap", 2), ("d-link", "ap", 2), ("aerohive", "ap", 3),
    ("cisco", "router", 2), ("yamaha", "router", 3), ("juniper", "router", 3),
    ("fortinet", "router", 3), ("allied telesis", "router", 2), ("mikrotik", "router", 3),
    ("intel", "pc", 2), ("realtek", "pc", 1), ("dell", "pc", 3), ("lenovo", "pc", 3),
    ("apple", "pc", 2), ("microsoft", "pc", 2), ("asustek", "pc", 2), ("gigabyte", "pc", 2),
    ("micro-star", "pc", 2), ("acer", "pc", 3), ("fujitsu client", "pc", 3), ("vaio", "pc", 3),
    ("espressif", "iot", 3), ("raspberry", "iot", 3), ("tuya", "iot", 3), ("murata", "iot", 2),
    ("hikvision", "iot", 3), ("dahua", "iot", 3), ("axis communications", "iot", 3),
    ("allterco", "iot", 3), ("itead", "iot", 3), ("wiznet", "iot", 3), ("amazon", "iot", 2),
    ("sonos", "iot", 3), ("nest labs", "iot", 3),
]

# 開いているポート → (種類, 点数)
PORT_RULES = {
    9100: [("printer", 3)], 515: [("printer", 2)], 631: [("printer", 3)],
    135: [("pc", 2)], 139: [("pc", 1)], 445: [("pc", 2)], 3389: [("pc", 2)],
    554: [("iot", 3)], 1883: [("iot", 2)], 8883: [("iot", 2)], 23: [("iot", 1)],
}

NAME_RULES = [
    (re.compile(r"(?<![a-z])(print|prn|mfp)|複合機", re.I), "printer", 2),
    (re.compile(r"(^|[-_])ap\d*([-_]|$)|(?<![a-z])(wifi|wlan|aterm)", re.I), "ap", 2),
    (re.compile(r"(?<![a-z])(cam(era)?|sensor|iot)(?![a-z])", re.I), "iot", 2),
    (re.compile(r"desktop|laptop|(?<![a-z])(note|pc)\d*", re.I), "pc", 1),
]


@dataclass
class Classification:
    kind: str
    confidence: str  # 高 / 中 / 低 / -
    evidence: List[str]


def classify(vendor: Optional[str], ports: List[int], name: Optional[str],
             random_mac: bool = False) -> Classification:
    scores = {k: 0 for k in KINDS if k != "unknown"}
    evidence = []
    if random_mac:
        evidence.append("ランダムMAC（メーカー不明）")
    if vendor:
        low = vendor.lower()
        hit = False
        for word, kind, pts in VENDOR_RULES:
            if word in low:
                scores[kind] += pts
                hit = True
        evidence.append("メーカー: %s%s" % (vendor, "" if hit else "（種類の手がかりなし）"))
    for p in sorted(ports):
        for kind, pts in PORT_RULES.get(p, []):
            scores[kind] += pts
            evidence.append("ポート %d 応答 → %s" % (p, kind))
    if name:
        for rx, kind, pts in NAME_RULES:
            if rx.search(name):
                scores[kind] += pts
                evidence.append("機器名: %s → %s" % (name, kind))
                break
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    (best, s1), (_, s2) = ranked[0], ranked[1]
    if s1 <= 0:
        return Classification("unknown", "-", evidence)
    if s1 >= 3 and s1 - s2 >= 2:
        conf = "高"
    elif s1 > s2:
        conf = "中"
    else:
        conf = "低"
    return Classification(best, conf, evidence)
