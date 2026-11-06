"""異常の通知。新しく起きた異常と復旧をまとめ、生成 AI に原因の見立てを頼み、メールで知らせる。

AI が使えなくても、事実だけのメールは必ず送る。社内の AI（ai_endpoints）を先に試し、
だめなら OpenAI（openai_key.txt があるときだけ）へ。外部へ出す文面では機器名と IP を伏せる。
"""
import json
import os
import re
import smtplib
import threading
import time
import traceback
from email.message import EmailMessage

from .engine import (CERT_ALERT_DAYS, CLOCK_ALERT, STALE_AFTER, cert_days, clock_problem,
                     inventory_problems, required_problems)
from .present import CHANGE_LABEL, KIND_LABEL, _device_label

MAX_LISTED = 10          # 1通に載せる異常の数
AI_TIMEOUT = 90
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
SYSTEM_PROMPT = ("あなたはネットワーク・サーバー運用の補助です。与えられた事実と機器の状況だけから、"
                 "日本語で次の形に絞って答えてください。全体で600字程度。\n"
                 "1行目: 見立ての要約\n原因の候補: 最大3つ(確度を高/中/低で、根拠は与えた事実から)\n"
                 "まず確認すること: 最大3つ(その機器のOSで実行できるコマンド。WindowsにLinuxのコマンドを案内しない)\n"
                 "緊急度: 高/中/低と一言の理由\n"
                 "与えられていないIP・機器名・パスを作らない。事実に無いことは推測だと明記する。")
CHANGE_HOURS = 72   # 異常の手がかりとして添える、直近の変更の期間
MAX_CHANGES = 5


# 外部の AI へは、機器名・サービス名・証明書名などを出さず、この種別と件数だけを渡す
KIND_TEXT = {"down": "応答なし", "svc": "サービスの失敗", "late": "定期処理の遅れ", "task": "定期処理の失敗",
             "req": "必須項目の異常", "stale": "報告の停止", "cert": "証明書の期限", "clock": "時計のずれ", "eol": "サポートの終了"}


def _num(v):
    return ("%g" % v) if isinstance(v, (int, float)) else None


def device_context(engine, v, d, now):
    """AI に添える機器の状況（種類・OS・稼働率・負荷・直近の変更）。分からない項目は入れない。"""
    ctx = {"kind": KIND_LABEL.get(v["kind"], v["kind"])}
    if v.get("vendor"):
        ctx["vendor"] = v["vendor"]
    if v.get("avail") is not None:
        ctx["avail"] = round(100 * v["avail"])
    if d:
        ctx["os"] = d.get("os")
        names = [x.get("version") or x.get("name") for x in d.get("versions", []) if x.get("kind") == "os"]
        if names:
            ctx["os_name"] = names[0]
        m = d.get("metrics", {})
        ctx["load"] = {k: _num(m.get(k)) for k in ("cpu", "day_cpu_max", "mem", "day_mem_max", "disk", "day_disk")
                       if _num(m.get(k)) is not None}
        ch = [c for c in engine.changes(v["mac"], MAX_CHANGES) if now - c["ts"] <= CHANGE_HOURS * 3600]
        ctx["changes"] = ["%s %s %s" % (CHANGE_LABEL.get(c["kind"], c["kind"]), c["name"],
                                        "追加" if not c["old"] else "削除" if not c["new"] else "%s→%s" % (c["old"], c["new"]))
                          for c in ch]
    return ctx


def collect(engine, now):
    """いま起きている異常 {識別: {"label", "ip", "text", "kind", "ctx"}}。"""
    out = {}
    snap = engine.snapshot()
    for v in snap["devices"]:
        label = _device_label(v)
        inv0 = engine.inventory(v["mac"]) if v["reporting"] else None
        ctx = device_context(engine, v, inv0[1] if inv0 else None, now)

        def add(key, text):
            out["%s|%s" % (key, v["mac"])] = {"label": label, "ip": v["ip"], "text": text,
                                              "kind": KIND_TEXT.get(key.split("|")[0], "その他"),
                                              "ctx": ctx}
        if v["critical"] and v["status"] == "down":
            add("down", "応答がありません（連続して失敗、最終確認 %s）" % _ts(v["last_seen"]))
        inv = engine.inventory(v["mac"]) if v["reporting"] else None
        if not inv:
            continue
        ts, d = inv
        required = engine.required(v["mac"])
        svc, late, bad = inventory_problems(d)
        for s in svc:
            add("svc|%s" % s.get("name", ""), "サービス %s が %s" % (s.get("name", ""), s.get("state", "")))
        for t in late:
            add("late|%s|%s" % (t.get("name", ""), t.get("command", "")), "定期処理 %s が予定どおりに実行されていません" % t.get("name", ""))
        for t in bad:
            add("task|%s|%s" % (t.get("name", ""), t.get("command", "")), "定期処理 %s が失敗しました" % t.get("name", ""))
        for kind, key, reason in required_problems(d, required):
            add("req|%s|%s" % (kind, key), "必須の項目 %s: %s" % (key, reason))
        if required and now - ts > STALE_AFTER:
            add("stale", "報告が止まっています（必須の項目を確認できません。最終報告 %s）" % _ts(ts))
        for name, _src, days in cert_days(d, now, served_only=True):
            if days <= CERT_ALERT_DAYS:
                add("cert|%s" % name, "証明書 %s の期限が近い（残り %d 日）" % (name, int(days)))
        for f in d.get("security", []):
            if f["kind"] == "eol" and f["level"] == "ng":   # 版の確認が要る KEV 該当は、通知しない（画面に出す）
                add("eol|%s" % f["name"], f["text"])
        if clock_problem(d, CLOCK_ALERT):
            add("clock", "機器の時計が %d 秒ずれています" % abs(d["clock_offset"]))
    return out


def _ts(ts):
    return time.strftime("%m/%d %H:%M", time.localtime(ts)) if ts else "-"


def _ctx_line(name, ctx, external):
    parts = ["種類=%s" % ctx.get("kind", "不明")]
    if ctx.get("os"):
        parts.append("OS=%s" % (ctx["os"] if external or not ctx.get("os_name") else "%s(%s)" % (ctx["os"], ctx["os_name"])))
    if ctx.get("vendor") and not external:
        parts.append("メーカー=%s" % ctx["vendor"])
    if ctx.get("avail") is not None:
        parts.append("稼働率(7日)=%d%%" % ctx["avail"])
    load = ctx.get("load") or {}
    names = (("cpu", "CPU現在"), ("day_cpu_max", "CPU24h最大"), ("mem", "メモリ現在"),
             ("day_mem_max", "メモリ24h最大"), ("disk", "ディスク現在"), ("day_disk", "ディスク24h平均"))
    shown = ["%s%s%%" % (label, load[k]) for k, label in names if k in load]
    if shown:
        parts.append("負荷: " + " ".join(shown))
    if ctx.get("changes") and not external:   # 変更の中身(ソフト名など)は、外部へは出さない
        parts.append("直近%d時間の変更: %s" % (CHANGE_HOURS, "; ".join(ctx["changes"])))
    return "- %s: %s" % (name, "、".join(parts))


def context_text(incidents, external=False, names=None):
    """AI に渡す機器の状況。同時に異常な機器の数も添える(原因が共通かの手がかり)。"""
    seen, lines = set(), []
    for i in incidents[:MAX_LISTED]:
        if i["label"] in seen or not i.get("ctx"):
            continue
        seen.add(i["label"])
        lines.append(_ctx_line((names or {}).get(i["label"], i["label"]), i["ctx"], external))
    lines.append("同時に異常な機器: %d台" % len({i["label"] for i in incidents}))
    return "\n".join(lines)


def external_facts(incidents):
    """外部の AI に渡す事実。機器は D1, D2… に置き換え、異常は種別と件数だけにする。(文面, 対応表)"""
    order, back, counts = [], {}, {}
    for i in incidents:
        if i["label"] not in order:
            order.append(i["label"])
        kinds = counts.setdefault(i["label"], {})
        kinds[i.get("kind", "その他")] = kinds.get(i.get("kind", "その他"), 0) + 1
    lines = []
    for n, label in enumerate(order, 1):
        token = "D%d" % n
        back[token] = label
        lines.append("- %s: %s" % (token, "、".join("%s %d件" % kv for kv in counts[label].items())))
    token_of = {label: token for token, label in back.items()}
    return "\n".join(lines) + "\n\n機器の状況:\n" + context_text(incidents, True, token_of), back


def unmask(text, back):
    return re.sub(r"\bD(\d+)\b", lambda m: back.get(m.group(0), m.group(0)), text)


def facts_text(incidents):
    return "\n".join("- %s: %s" % (i["label"], i["text"]) for i in incidents[:MAX_LISTED])


def _read_secret(base_dir, name):
    try:
        with open(os.path.join(base_dir, name), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def ask_one(url, model, key, facts):
    import urllib.request
    body = {"model": model, "temperature": 0.2, "max_tokens": 900,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": "次の異常が起きています。\n" + facts}]}
    if "openai.com" not in url:
        body["chat_template_kwargs"] = {"enable_thinking": False}   # 社内の推論サーバーが考察を長々と出さないように
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url, json.dumps(body).encode("utf-8"), headers)
    with urllib.request.urlopen(req, timeout=AI_TIMEOUT) as r:
        text = json.load(r)["choices"][0]["message"]["content"]
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S).strip()
    if not text:
        raise ValueError("empty answer")
    return text


def ask_ai(settings, base_dir, incidents, log=print):
    """(見立て, 使った AI) か (None, None)。社内の AI を順に試し、最後に OpenAI。"""
    facts = facts_text(incidents) + "\n\n機器の状況:\n" + context_text(incidents)
    tries = [(e["url"], e["model"], _read_secret(base_dir, os.path.basename(e["key_file"])) if e.get("key_file") else "", False)
             for e in settings.ai_endpoints]
    key = _read_secret(base_dir, "openai_key.txt")
    if key:
        tries.append((OPENAI_URL, settings.openai_model, key, True))
    for url, model, k, external in tries:
        try:
            if external:
                masked, back = external_facts(incidents)
                return unmask(ask_one(url, model, k, masked), back), "OpenAI(%s)" % model
            return ask_one(url, model, k, facts), model
        except Exception as e:   # どの AI も使えなくても、事実だけで通知する
            log("notify: AI %s が使えません: %s" % (model, e))
    return None, None


def mail_ready(settings, base_dir):
    return bool(settings.smtp_host and settings.smtp_user and settings.notify_to
                and _read_secret(base_dir, "smtp_password.txt"))


def send_mail(settings, base_dir, subject, body):
    password = _read_secret(base_dir, "smtp_password.txt")
    if not mail_ready(settings, base_dir):
        raise RuntimeError("メール設定が足りません（smtp_host / smtp_user / notify_to / smtp_password.txt）")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.notify_from or settings.smtp_user
    msg["To"] = settings.notify_to
    msg.set_content(body)
    with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
        smtp.login(settings.smtp_user, password)
        smtp.send_message(msg)


class Notifier:
    def __init__(self, engine, settings, base_dir, clock=time.time, sender=None, asker=None, log=print, ready=None):
        self.engine, self.s, self.base = engine, settings, base_dir
        self.clock, self.log = clock, log
        self.ready = ready or (lambda: mail_ready(settings, base_dir))
        self.sender = sender or (lambda subject, body: send_mail(settings, base_dir, subject, body))
        self.asker = asker or (lambda incidents: ask_ai(settings, base_dir, incidents, log))
        self.path = os.path.join(base_dir, "notify_state.json")
        self.open = {}         # 識別 -> {"label","ip","text","first","mailed"}
        self.recovered = []    # まだ知らせていない復旧 [{"label","text"}]
        self.last_mail = 0.0
        self._load()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            ok = ("label", "ip", "text", "first", "mailed")
            self.open = {k: v for k, v in data.get("open", {}).items()
                         if isinstance(v, dict) and all(f in v for f in ok)}
            self.recovered = [r for r in data.get("recovered", [])
                              if isinstance(r, dict) and "label" in r and "text" in r]
        except (OSError, ValueError, AttributeError, TypeError):
            self.open, self.recovered = {}, []   # 壊れていれば、空から始める

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"open": self.open, "recovered": self.recovered}, f, ensure_ascii=False)
        os.replace(tmp, self.path)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(60):
            try:
                self.tick()
            except Exception:
                self.log("notify: " + traceback.format_exc())

    def tick(self):
        now = self.clock()
        current = collect(self.engine, now)
        hold = self.s.notify_hold_minutes * 60
        for key, inc in current.items():
            if key not in self.open:
                self.open[key] = dict(inc, first=now, mailed=False)
            self.open[key].pop("gone", None)
        for key in [k for k in self.open if k not in current]:
            old = self.open[key]
            old.setdefault("gone", now)
            if now - old["gone"] >= hold:   # 一瞬の途切れで「復旧」としない
                del self.open[key]
                if old["mailed"]:
                    self.recovered.append({"label": old["label"], "text": old["text"]})
        pending = [i for i in self.open.values() if not i["mailed"] and "gone" not in i and now - i["first"] >= hold]
        if (pending or self.recovered) and now - self.last_mail >= self.s.notify_min_interval_minutes * 60:
            if self.ready():
                self._mail(pending)
            else:
                self.log("notify: メール設定が足りないため送りません")
                self.last_mail = now
        self._save()

    def _mail(self, pending):
        parts, ai_note = [], ""
        if pending:
            parts.append("■ 新しく起きた異常（%d件）\n%s" % (len(pending), facts_text(pending)))
            if len(pending) > MAX_LISTED:
                parts.append("（ほか %d 件は画面で確認してください）" % (len(pending) - MAX_LISTED))
            text, who = self.asker(pending)
            parts.append("■ AI の見立て（%s）\n%s\n※ AI の推測です。事実の確認は上の一覧と画面で行ってください。" % (who, text)
                         if text else "■ AI の見立て\n利用できませんでした（上の事実のみ）")
        if self.recovered:
            more = len(self.recovered) - MAX_LISTED
            parts.append("■ 復旧（次の異常が解消しました）\n" + "\n".join(
                "- %s: %s" % (r["label"], r["text"]) for r in self.recovered[:MAX_LISTED])
                + ("\n（ほか %d 件）" % more if more > 0 else ""))
        if self.s.notify_link:
            parts.append("画面: " + self.s.notify_link)
        subject = "[net_view] " + ("異常 %d件" % len(pending) if pending else "復旧 %d件" % len(self.recovered))
        if pending and self.recovered:
            subject += "・復旧 %d件" % len(self.recovered)
        try:
            self.sender(subject, "\n\n".join(parts))
        except Exception as e:   # 送れなかったら、次の巡回でもう一度
            self.log("notify: メールを送れません: %s" % e)
            self.last_mail = self.clock()   # すぐ繰り返さず、次の間隔まで待つ
            return
        self.last_mail = self.clock()
        for i in pending:
            i["mailed"] = True
        self.recovered = []


def send_test(settings, base_dir, log=print):
    """設定の確認用。AI とメールを実際に1回ずつ使う（架空の異常）。"""
    inc = [{"label": "テスト機器", "ip": "192.0.2.1", "text": "これは設定確認のテストです（実際の異常ではありません）"}]
    text, who = ask_ai(settings, base_dir, inc, log)
    body = "net_view の通知設定の確認です。\n\nAI: %s\n%s" % (who or "利用できませんでした", text or "")
    send_mail(settings, base_dir, "[net_view] テスト通知", body)
    return who
