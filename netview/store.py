"""履歴 DB（SQLite）。機器は MAC をキーにするので、IP が変わっても同じ機器として追える。"""
import json
import sqlite3
import threading
from typing import List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
    mac TEXT PRIMARY KEY, ip TEXT, first_seen REAL, last_seen REAL,
    vendor TEXT, name TEXT, ports TEXT, enriched_ts REAL,
    kind_auto TEXT, conf TEXT, evidence TEXT, kind_override TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS results(
    ts REAL, mac TEXT, ok INTEGER, method TEXT, rtt REAL);
CREATE INDEX IF NOT EXISTS ix_results ON results(mac, ts);
CREATE TABLE IF NOT EXISTS scans(ts REAL, kind TEXT, blind INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS hops(ts REAL, n INTEGER, ip TEXT, rtt REAL, name TEXT, org TEXT);
CREATE TABLE IF NOT EXISTS inventory(mac TEXT PRIMARY KEY, ts REAL, data TEXT);
CREATE TABLE IF NOT EXISTS changes(ts REAL, mac TEXT, kind TEXT, name TEXT, old TEXT, new TEXT);
CREATE INDEX IF NOT EXISTS ix_changes ON changes(mac, ts);
CREATE TABLE IF NOT EXISTS required(mac TEXT, kind TEXT, key TEXT, PRIMARY KEY(mac, kind, key));
CREATE TABLE IF NOT EXISTS categories(
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, pos INTEGER NOT NULL,
    builtin_kind TEXT UNIQUE);
"""


NO_VERSION = "（版不明）"
MAX_CHANGES_PER_REPORT = 200
MAX_CHANGES_PER_DEVICE = 2000


def version_map(data: dict) -> dict:
    """報告の中の「(種別, 名前) → バージョン」。OS・ミドル・コンテナのイメージ・導入ソフトを同じ形にして、前回と比べる。"""
    out = {}
    for v in data.get("versions", []):
        out[(v.get("kind", ""), v.get("name", ""))] = v.get("version", "")
    for s in data.get("software", []):
        out[("software", s.get("name", ""))] = s.get("version", "")
    return out


def diff_versions(old: dict, new: dict) -> list:
    """前回との差 [(種別, 名前, 前, 後)]。追加は前が空、削除は後が空。"""
    shown = lambda v: "" if v is None else (v or NO_VERSION)   # noqa: E731  無いのと、版が空なのを区別する
    return [(key[0], key[1], shown(old.get(key)), shown(new.get(key)))
            for key in sorted(set(old) | set(new)) if old.get(key) != new.get(key)]


class Store:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            for alter in ("ALTER TABLE scans ADD COLUMN blind INTEGER DEFAULT 0",   # 古い DB に無い列
                          "ALTER TABLE devices ADD COLUMN category_id INTEGER",
                          "ALTER TABLE devices ADD COLUMN label TEXT",
                          "ALTER TABLE hops ADD COLUMN name TEXT",
                          "ALTER TABLE hops ADD COLUMN org TEXT"):
                try:
                    self.conn.execute(alter)
                except sqlite3.OperationalError:
                    pass

    def _exec(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def _all(self, sql, args=()):
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def upsert_devices(self, rows: List[tuple], ts: float):
        """rows: [(mac, ip)]。1回のトランザクションでまとめて書く。"""
        with self.lock:
            self.conn.executemany(
                "INSERT INTO devices(mac, ip, first_seen, last_seen) VALUES(?,?,?,?) "
                "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, last_seen=excluded.last_seen",
                [(mac, ip, ts, ts) for mac, ip in rows])
            self.conn.commit()

    def add_results(self, rows: List[tuple]):
        with self.lock:
            self.conn.executemany(
                "INSERT INTO results(ts, mac, ok, method, rtt) VALUES(?,?,?,?,?)", rows)
            self.conn.commit()

    def set_enrichment(self, mac, vendor, name, ports, ts, kind, conf, evidence):
        self._exec(
            "UPDATE devices SET vendor=?, name=COALESCE(?, name), ports=?, enriched_ts=?, kind_auto=?, "
            "conf=?, evidence=? WHERE mac=?",
            (vendor, name, json.dumps(ports), ts, kind, conf, json.dumps(evidence, ensure_ascii=False), mac))

    def set_override(self, mac: str, kind: Optional[str]):
        self._exec("UPDATE devices SET kind_override=? WHERE mac=?", (kind, mac))

    def set_label(self, mac: str, label: str):
        """利用者が付ける表示名。空にすると未設定に戻る。"""
        self._exec("UPDATE devices SET label=? WHERE mac=?", (label.strip() or None, mac))

    def set_note(self, mac: str, note: str):
        self._exec("UPDATE devices SET note=? WHERE mac=?", (note, mac))

    # ---- カテゴリ（見出し）。名称・並び・追加は利用者が決める ------------------
    def ensure_builtin_categories(self, defaults: List[tuple]):
        """defaults: [(種類, 初期の名称)]。無いものだけ足す（利用者が付けた名称は上書きしない）。"""
        with self.lock:
            for kind, name in defaults:
                pos = self.conn.execute("SELECT COALESCE(MAX(pos), 0) + 1 FROM categories").fetchone()[0]
                self.conn.execute(
                    "INSERT OR IGNORE INTO categories(name, pos, builtin_kind) VALUES(?,?,?)",
                    (name, pos, kind))
            self.conn.commit()

    def categories(self):
        return self._all("SELECT id, name, pos, builtin_kind FROM categories ORDER BY pos, id")

    def add_category(self, name: str, before_kind: str = "unknown") -> int:
        """末尾ではなく before_kind の既定カテゴリの手前に足す（「種類不明」を最後に保つ）。"""
        with self.lock:
            row = self.conn.execute("SELECT pos FROM categories WHERE builtin_kind=?", (before_kind,)).fetchone()
            if row:
                pos = row[0]
                self.conn.execute("UPDATE categories SET pos=pos+1 WHERE pos>=?", (pos,))
            else:
                pos = self.conn.execute("SELECT COALESCE(MAX(pos), 0) + 1 FROM categories").fetchone()[0]
            cur = self.conn.execute("INSERT INTO categories(name, pos) VALUES(?,?)", (name, pos))
            self.conn.commit()
            return cur.lastrowid

    def rename_category(self, cat_id: int, name: str):
        if not name.strip():
            return
        self._exec("UPDATE categories SET name=? WHERE id=?", (name, cat_id))

    def delete_category(self, cat_id: int) -> bool:
        """利用者が作ったカテゴリだけ消せる。中の機器は自動の振り分けに戻る。"""
        with self.lock:
            cur = self.conn.execute("DELETE FROM categories WHERE id=? AND builtin_kind IS NULL", (cat_id,))
            if cur.rowcount:
                self.conn.execute("UPDATE devices SET category_id=NULL WHERE category_id=?", (cat_id,))
            self.conn.commit()
            return bool(cur.rowcount)

    def set_category_id(self, mac: str, cat_id: Optional[int]):
        self._exec("UPDATE devices SET category_id=? WHERE mac=?", (cat_id, mac))

    # ---- 導入した機器からの報告（動いているサービス・ソフト・定期処理・コンテナ） ----
    def mac_by_ip(self, ip: str) -> Optional[str]:
        rows = self._all("SELECT mac FROM devices WHERE ip=? AND mac NOT LIKE 'ip-%' "
                         "ORDER BY last_seen DESC LIMIT 1", (ip,))
        return rows[0]["mac"] if rows else None

    def save_inventory(self, mac: str, ts: float, data: str):
        """報告のたびにその機器の分を丸ごと入れ替える。前回との差（バージョンの変更・ソフトの追加と削除）は履歴に残す。
        最初の報告は基準なので、変更には数えない。"""
        with self.lock:
            before = self.conn.execute("SELECT data FROM inventory WHERE mac=?", (mac,)).fetchone()
            if before is not None:
                old, new = json.loads(before["data"]), json.loads(data)
                for field in ("software", "versions"):
                    if not new.get(field) and old.get(field):
                        new[field] = old[field]   # 一覧が丸ごと空なのは、取得の失敗とみなす（全部が削除された、とは記録しない）
                        data = json.dumps(new)    # 基準も前回のまま残す（空を基準にすると、次に戻ったとき「追加」だらけになる）
                old_map, new_map = version_map(old), version_map(new)
                if not old.get("versions"):   # バージョンを集めない旧版の報告が基準のとき、初めて分かった分は変更に数えない
                    for key, ver in new_map.items():
                        if key[0] != "software" and key not in old_map or old_map.get(key) == "":
                            old_map[key] = ver
                changes = diff_versions(old_map, new_map)
                self.conn.executemany("INSERT INTO changes(ts, mac, kind, name, old, new) VALUES(?,?,?,?,?,?)",
                                      [(ts, mac) + c for c in changes[:MAX_CHANGES_PER_REPORT]])
                self.conn.execute("DELETE FROM changes WHERE mac=? AND rowid NOT IN "
                                  "(SELECT rowid FROM changes WHERE mac=? ORDER BY ts DESC, rowid DESC LIMIT ?)",
                                  (mac, mac, MAX_CHANGES_PER_DEVICE))   # 1機器の履歴が膨らみ続けないように
            self.conn.execute("INSERT INTO inventory(mac, ts, data) VALUES(?,?,?) "
                              "ON CONFLICT(mac) DO UPDATE SET ts=excluded.ts, data=excluded.data", (mac, ts, data))
            self.conn.commit()

    def changes(self, mac: str, limit: int = 200):
        return [dict(r) for r in self._all(
            "SELECT ts, kind, name, old, new FROM changes WHERE mac=? ORDER BY ts DESC, rowid DESC LIMIT ?", (mac, limit))]

    def add_change(self, mac: str, ts: float, kind: str, name: str, old: str, new: str):
        self._exec("INSERT INTO changes(ts, mac, kind, name, old, new) VALUES(?,?,?,?,?,?)",
                   (ts, mac, kind, name, old, new))

    def inventory(self, mac: str):
        rows = self._all("SELECT ts, data FROM inventory WHERE mac=?", (mac,))
        return rows[0] if rows else None

    # ---- 「止まったら困る」の印（サービス・コンテナ・定期処理）。報告の内容とは別に、利用者の印として残す ----
    def set_required(self, mac: str, kind: str, key: str, on: bool):
        if on:
            self._exec("INSERT OR IGNORE INTO required(mac, kind, key) VALUES(?,?,?)", (mac, kind, key))
        else:
            self._exec("DELETE FROM required WHERE mac=? AND kind=? AND key=?", (mac, kind, key))

    def required(self, mac: str):
        return {(r["kind"], r["key"]) for r in self._all("SELECT kind, key FROM required WHERE mac=?", (mac,))}

    def devices(self):
        return self._all("SELECT * FROM devices")

    def device(self, mac: str):
        rows = self._all("SELECT * FROM devices WHERE mac=?", (mac,))
        return rows[0] if rows else None

    def recent(self, mac: str, n: int):
        return self._all(
            "SELECT ts, ok, method, rtt FROM results WHERE mac=? ORDER BY ts DESC LIMIT ?",
            (mac, n))

    def availability(self, mac: str, since: float):
        """(応答のあった回数, 全体の回数)"""
        r = self._all(
            "SELECT COALESCE(SUM(ok),0) AS ok, COUNT(*) AS n FROM results WHERE mac=? AND ts>=?",
            (mac, since))[0]
        return int(r["ok"]), int(r["n"])

    def rtt_stats(self, mac: str, since: float):
        """期間内の応答時間（ms）の平均・最大と、(応答した回数, 全体の回数)。応答時間が無ければ平均・最大は None。"""
        r = self._all("SELECT AVG(rtt) AS avg, MAX(rtt) AS mx, COALESCE(SUM(ok),0) AS ok, COUNT(*) AS n "
                      "FROM results WHERE mac=? AND ts>=?", (mac, since))[0]
        return r["avg"], r["mx"], int(r["ok"]), int(r["n"])

    def fail_streak(self, mac: str) -> int:
        """直近の連続失敗回数（最後に成功した記録より後の失敗の数）。"""
        r = self._all(
            "SELECT COUNT(*) AS n FROM results WHERE mac=? AND ts > "
            "COALESCE((SELECT MAX(ts) FROM results WHERE mac=? AND ok=1), 0)", (mac, mac))[0]
        return int(r["n"])

    def ever_ping(self, mac: str, since: float) -> bool:
        """期間内に ICMP の応答があったか（ICMP を遮断する機器との区別に使う）。"""
        return bool(self._all(
            "SELECT 1 FROM results WHERE mac=? AND ok=1 AND method='ping' AND ts>=? LIMIT 1",
            (mac, since)))

    def delete_device(self, mac: str):
        self._exec("DELETE FROM devices WHERE mac=?", (mac,))
        self._exec("DELETE FROM results WHERE mac=?", (mac,))

    def forget_device(self, mac: str):
        """利用者が消した機器。機器の記録に加えて、報告・必須の印・変更履歴も消す（残すと、消した機器の名前が画面に残る）。"""
        with self.lock:
            for table in ("devices", "results", "inventory", "required", "changes"):
                self.conn.execute("DELETE FROM %s WHERE mac=?" % table, (mac,))
            self.conn.commit()

    def replace_device(self, old: str, new: str):
        """機器の交換。利用者が付けた設定（表示名・メモ・種類・見出し・必須の印）を新しい記録に引き継ぎ、
        古い記録は消す。新しい側に既にある設定は上書きしない。"""
        with self.lock:
            o = self.conn.execute("SELECT label, note, kind_override, category_id FROM devices WHERE mac=?",
                                  (old,)).fetchone()
            if o is not None:
                self.conn.execute(
                    "UPDATE devices SET label=COALESCE(label, ?), note=COALESCE(NULLIF(note, ''), ?), "
                    "kind_override=COALESCE(kind_override, ?), category_id=COALESCE(category_id, ?) WHERE mac=?",
                    (o["label"], o["note"], o["kind_override"], o["category_id"], new))
            self.conn.execute("UPDATE OR IGNORE required SET mac=? WHERE mac=?", (new, old))
            self.conn.commit()
        self.delete_device(old)

    def save_hops(self, ts: float, hops: List[dict]):
        if not hops:   # 取得に失敗したときは、前回の経路を消さない
            return
        with self.lock:
            self.conn.execute("DELETE FROM hops")
            self.conn.executemany(
                "INSERT INTO hops(ts, n, ip, rtt, name, org) VALUES(?,?,?,?,?,?)",
                [(ts, h["n"], h["ip"], h["rtt"], h.get("name"), h.get("org")) for h in hops])
            self.conn.commit()

    def last_hops(self):
        return [dict(r) for r in self._all("SELECT ts, n, ip, rtt, name, org FROM hops ORDER BY n")]

    def add_scan(self, ts: float, kind: str, blind: bool = False):
        self._exec("INSERT INTO scans(ts, kind, blind) VALUES(?,?,?)", (ts, kind, int(blind)))

    def last_scan(self):
        """(時刻, 観測不能だったか)。巡回の記録がなければ (None, False)。"""
        rows = self._all("SELECT ts, blind FROM scans ORDER BY ts DESC LIMIT 1")
        return (rows[0]["ts"], bool(rows[0]["blind"])) if rows else (None, False)

    def prune(self, before: float):
        with self.lock:
            self.conn.execute("DELETE FROM results WHERE ts<?", (before,))
            self.conn.execute("DELETE FROM scans WHERE ts<?", (before,))
            self.conn.execute("DELETE FROM inventory WHERE mac NOT IN (SELECT mac FROM devices)")
            self.conn.execute("DELETE FROM required WHERE mac NOT IN (SELECT mac FROM devices)")
            self.conn.execute("DELETE FROM changes WHERE mac NOT IN (SELECT mac FROM devices) OR ts<?",
                              (before - 365 * 86400,))   # 変更の履歴は、ほかの記録より長く（1年）残す
            self.conn.commit()
