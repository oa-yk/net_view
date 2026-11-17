"""tkinter の画面。普段は最小化しておき、異常のときだけ前面に出る。"""
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, simpledialog, ttk

from .engine import required_problems
from .present import (CHIP_W, CHIP_H, GAP, BG, BG_HEAD, CARD, CHANGE_LABEL, CHIP_BASE, COLORS, DRAG_MIN, EDGE, FONT, INK, ITEM_LABEL, KIND_LABEL, LINE, MAX_CATEGORY_NAME, MAX_LABEL, MUTED, OVERALL_COLOR, OVERALL_TEXT, RESULT_LABEL, SERVICE_MARK, STATUS_LABEL, TEXT, _SUFFIX, _ago, _clip, _device_label, _epoch_text, _fmt_date, _fmt_ts, _problem_name, check_rows, check_warnings, device_report, device_rows, format_changes, inventory_rows, inventory_summary, is_problem_row, load_warnings, metric_rows, same_name_text, short_vendor, status_report, task_status)

# ---- tkinter 用の部品 ----
def _mix(base, color, ratio):
    """base に color を ratio だけ混ぜた色（#rrggbb）。"""
    b = [int(base[i:i + 2], 16) for i in (1, 3, 5)]
    c = [int(color[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * ratio) for x, y in zip(b, c))


def _apply_style(root):
    """ttk の部品（ボタン・入力欄・スクロールバー）をダークテーマに揃える。"""
    st = ttk.Style(root)
    try:
        st.theme_use("clam")
    except tk.TclError:
        return
    st.configure(".", background=BG, foreground=TEXT, fieldbackground=CARD, font=(FONT, 9),
                 bordercolor=EDGE, lightcolor=BG, darkcolor=BG, troughcolor=BG_HEAD)
    st.configure("TFrame", background=BG)
    st.configure("TLabel", background=BG, foreground=TEXT)
    st.configure("Head.TFrame", background=BG_HEAD)
    st.configure("Head.TLabel", background=BG_HEAD, foreground=MUTED)
    st.configure("TButton", background=CARD, foreground=TEXT, bordercolor=EDGE, padding=(12, 5),
                 focuscolor=CARD, relief="flat")
    st.map("TButton", background=[("active", "#27324f"), ("disabled", BG_HEAD)],
           foreground=[("disabled", MUTED)])
    st.configure("Accent.TButton", background="#3b6fe0", foreground="white", bordercolor="#3b6fe0")
    st.map("Accent.TButton", background=[("active", "#5385f0"), ("disabled", "#2a3a66")],
           foreground=[("disabled", MUTED)])
    st.configure("TEntry", fieldbackground=CARD, foreground=TEXT, insertcolor=TEXT, bordercolor=EDGE)
    st.configure("TCombobox", fieldbackground=CARD, foreground=TEXT, background=CARD,
                 arrowcolor=TEXT, bordercolor=EDGE)
    st.map("TCombobox", fieldbackground=[("readonly", CARD)], foreground=[("readonly", TEXT)])
    st.configure("TNotebook", background=BG, bordercolor=EDGE, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", background=BG_HEAD, foreground=MUTED, padding=(16, 7), bordercolor=EDGE)
    st.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", TEXT)])
    st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, bordercolor=EDGE,
                 borderwidth=0, rowheight=24)
    st.configure("Treeview.Heading", background=BG_HEAD, foreground=MUTED, relief="flat", padding=(6, 4))
    st.map("Treeview", background=[("selected", "#33406a")], foreground=[("selected", TEXT)])
    st.map("Treeview.Heading", background=[("active", BG_HEAD)])
    st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, bordercolor=EDGE,
                 borderwidth=0, rowheight=24)
    st.configure("Treeview.Heading", background=BG_HEAD, foreground=MUTED, relief="flat", padding=(6, 4))
    st.map("Treeview", background=[("selected", "#33406a")], foreground=[("selected", TEXT)])
    st.map("Treeview.Heading", background=[("active", BG_HEAD)])
    st.configure("Vertical.TScrollbar", background=EDGE, troughcolor=BG, bordercolor=BG,
                 arrowcolor=MUTED, gripcount=0)
    st.map("Vertical.TScrollbar", background=[("active", "#3a4668")])
    root.option_add("*TCombobox*Listbox.background", CARD)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)


def _dark_titlebar(win):
    """Windows 10/11 のタイトルバーも暗くする（効かない環境では何もしない）。"""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
        val = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


class App:
    def __init__(self, root, engine, settings, receiver=None):
        self.root = root
        self.engine = engine
        self.s = settings
        self.receiver = receiver
        self.snap = engine.snapshot()
        self.prev_overall = "ok"
        self.next_scan = 0.0   # 起動直後に1回巡回する
        self._worker = None
        self._done = False     # 巡回スレッドが終わったことを画面側へ伝える

        root.title("net_view")
        root.geometry("1180x740")
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", root.iconify)   # ×は終了でなく最小化
        _apply_style(root)
        _dark_titlebar(root)

        top = ttk.Frame(root, style="Head.TFrame", padding=(16, 12))
        top.pack(fill="x")
        self.badge = tk.Label(top, text="", fg=INK, font=(FONT, 13, "bold"), padx=18, pady=5)
        self.badge.pack(side="left")
        text_col = ttk.Frame(top, style="Head.TFrame")
        text_col.pack(side="left", padx=16)
        tk.Label(text_col, text="net_view", bg=BG_HEAD, fg=TEXT, font=(FONT, 12, "bold")).pack(anchor="w")
        self.info = ttk.Label(text_col, text="", style="Head.TLabel")
        self.info.pack(anchor="w")
        ttk.Button(top, text="終了", command=self.quit).pack(side="right")
        ttk.Button(top, text="初回調査（経路を追う）", command=self.confirm_survey).pack(side="right", padx=8)
        ttk.Button(top, text="カテゴリ追加", command=self.add_category).pack(side="right")
        self.btn_copy = ttk.Button(top, text="状況をコピー", command=self.copy_status)
        self.btn_copy.pack(side="right", padx=(0, 8))
        self.btn_scan = ttk.Button(top, text="今すぐ巡回", style="Accent.TButton",
                                   command=lambda: self.start("manual"))
        self.btn_scan.pack(side="right")

        legend = ttk.Frame(root, style="Head.TFrame", padding=(16, 0, 16, 10))
        legend.pack(fill="x")
        for key in ("up", "arp", "warn", "down", "off"):
            tk.Label(legend, text="●", bg=BG_HEAD, fg=COLORS[key], font=(FONT, 9)).pack(side="left")
            tk.Label(legend, text=STATUS_LABEL[key] + "　", bg=BG_HEAD, fg=MUTED, font=(FONT, 8)).pack(side="left")
        tk.Label(legend, text="カードをドラッグして移動 ／ 見出しをダブルクリックで名称変更（右クリックで削除）",
                 bg=BG_HEAD, fg=MUTED, font=(FONT, 8)).pack(side="right")

        body = ttk.Frame(root)
        body.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(body, bg=BG, highlightthickness=0)
        sb = ttk.Scrollbar(body, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda e: self.draw())
        self.canvas.bind("<MouseWheel>", lambda e: self.canvas.yview_scroll(-1 * (e.delta // 120), "units"))
        self.canvas.bind("<B1-Motion>", self._drag_move)
        self.canvas.bind("<ButtonRelease-1>", self._drag_end)
        self._sections = []   # (上端, 下端, カテゴリid)。ドラッグの移し先を決めるのに使う
        self._drag = None
        self._chip_seq = 0
        self._fonts = {"bold": tkfont.Font(root=root, family=FONT, size=9, weight="bold"),
                       "normal": tkfont.Font(root=root, family=FONT, size=9),
                       "small": tkfont.Font(root=root, family=FONT, size=8)}
        self._details = {}    # mac -> 開いている詳細ウィンドウ（ダブルクリックで二重に開かない）

        self.refresh()
        self.root.after(1000, self.tick)

    # ---- 巡回 -------------------------------------------------------
    def start(self, kind):
        if self._worker and self._worker.is_alive():
            return
        self.btn_scan.state(["disabled"])
        self._worker = threading.Thread(target=self._run, args=(kind,), daemon=True)
        self._worker.start()
        self.info.config(text="巡回中…", foreground=COLORS["seen"])

    def _run(self, kind):
        try:
            self.engine.run(kind)   # 失敗は engine.last_error に残り、画面に表示される
        finally:
            self._done = True

    def confirm_survey(self):
        t = self.s.trace_target
        if messagebox.askyesno(
            "初回調査",
            "外部アドレス %s までの経路を追跡します（tracert）。\n"
            "経路上のルータへ少数のパケットが送られます。他セグメントの機器は探索しません。\n\n実行しますか？" % t):
            self.start("survey")

    def tick(self):
        if self._done:   # 巡回が終わったら、必ず画面（バッジ・タイトル・ポップアップ）を更新する
            self._done = False
            self.btn_scan.state(["!disabled"])
            self.refresh()
        busy = self._worker is not None and self._worker.is_alive()
        now = time.time()
        if not busy and now >= self.next_scan:
            self.next_scan = now + self.s.interval_minutes * 60
            self.start("auto")
        self.root.after(1000, self.tick)

    # ---- 表示 -------------------------------------------------------
    def refresh(self):
        self.snap = self.engine.snapshot()
        s = self.snap
        text = OVERALL_TEXT[s["overall"]]
        if s["ng"]:
            text += " %d" % s["ng"]
        self.badge.config(text="● " + text, bg=OVERALL_COLOR[s["overall"]])
        self.root.title("net_view - %s" % text)   # 最小化中もタスクバーで分かる
        nxt = self.next_scan if self.next_scan else None
        msg = "最終巡回 %s　／　次回 %s" % (_fmt_ts(s["last_scan"]), _fmt_ts(nxt))
        if s["blind"]:
            msg += "　／　この PC のネットワークに接続できていないため観測不能（機器の停止ではありません）"
        if s["error"]:
            msg += "　／　巡回エラー: " + s["error"]
        rx_error = self.receiver.error if self.receiver else None
        if rx_error:
            msg += "　／　" + rx_error
        self.info.config(text=msg, foreground=COLORS["down"] if (s["blind"] or s["error"] or rx_error) else MUTED)
        if self.s.auto_popup and s["overall"] == "ng" and self.prev_overall != "ng":
            self.root.deiconify()
            self.root.lift()
        self.prev_overall = s["overall"]
        self.draw()

    # ---- 描画の部品 -------------------------------------------------
    def _fit(self, text, style, max_px):
        """text を max_px に収まるよう、実測した幅で末尾を省く。"""
        f = self._fonts[style]
        if f.measure(text) <= max_px:
            return text
        while text and f.measure(text + "…") > max_px:
            text = text[:-1]
        return text + "…"

    def _round(self, x1, y1, x2, y2, r=10, **kw):
        """角丸の四角形。"""
        pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
               x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
        return self.canvas.create_polygon(pts, smooth=True, **kw)

    def _tile(self, x, y, w, h, number, label, color):
        c = self.canvas
        self._round(x, y, x + w, y + h, 12, fill=CARD, outline=EDGE)
        c.create_text(x + 16, y + h * 0.40, anchor="w", text=str(number), fill=color,
                      font=(FONT, 20, "bold"))
        c.create_text(x + 16, y + h * 0.80, anchor="w", text=label, fill=MUTED, font=(FONT, 8))

    def _section(self, y, width, cat, count, bad=0):
        """カテゴリの見出し。ダブルクリックで名称変更、右クリックで削除（自作のもののみ）。"""
        c = self.canvas
        tag = "cat_%d" % cat["id"]
        title = c.create_text(20, y, anchor="nw", text=cat["name"], fill=TEXT, font=(FONT, 11, "bold"),
                              tags=(tag,))
        # 見出しの幅を実測して、その右に件数の札を置く
        px = c.bbox(title)[2] + 10
        pill = "%d台" % count
        pw = 8 * len(pill) + 14
        self._round(px, y + 1, px + pw, y + 21, 9, fill=EDGE, outline="", tags=(tag,))
        c.create_text(px + pw / 2, y + 11, text=pill, fill=MUTED, font=(FONT, 8, "bold"), tags=(tag,))
        if bad:
            bx = px + pw + 8
            label = "異常 %d" % bad
            bw = 9 * len(label) + 8
            self._round(bx, y + 1, bx + bw, y + 21, 9, fill=COLORS["down"], outline="", tags=(tag,))
            c.create_text(bx + bw / 2, y + 11, text=label, fill=INK, font=(FONT, 8, "bold"), tags=(tag,))
        c.create_line(20, y + 30, width - 20, y + 30, fill=LINE)
        c.tag_bind(tag, "<Double-Button-1>", lambda e, i=cat["id"]: self.rename_category(i))
        c.tag_bind(tag, "<Button-3>", lambda e, i=cat["id"]: self.category_menu(e, i))
        c.tag_bind(tag, "<Enter>", lambda e: c.configure(cursor="xterm"))
        c.tag_bind(tag, "<Leave>", lambda e: c.configure(cursor=""))

    def _node(self, x, y, w, h, color, text):
        """経路の1点。枠の色が状態を表す。"""
        self._round(x, y, x + w, y + h, 12, fill=CARD, outline=color, width=2)
        self.canvas.create_text(x + w / 2, y + h / 2, text=text, fill=TEXT, font=(FONT, 9, "bold"),
                                width=w - 12, justify="center")

    def _chip(self, x, y, d):
        c = self.canvas
        bad = d["status"] == "down"
        color = COLORS[d["status"]]
        self._chip_seq += 1
        tag = "dev_%d" % self._chip_seq   # MAC から作ると "ip-192.168.1.11" 等で衝突するため連番にする
        # 背景は状態の色をほんのり混ぜる（正常は緑、注意は橙、停止は赤みを帯びる）
        fill = _mix(CHIP_BASE, color, 0.30 if bad else 0.16)
        edge = _mix(CHIP_BASE, color, 0.70 if bad else 0.38)
        rect = self._round(x, y, x + CHIP_W, y + CHIP_H, 10, fill=fill, outline=edge,
                           width=2 if bad else 1, tags=(tag,))
        c.create_oval(x + 11, y + CHIP_H / 2 - 5, x + 21, y + CHIP_H / 2 + 5, fill=color, outline="", tags=(tag,))
        label = _device_label(d)
        tx = x + 32
        # 1行目 IP ／ 2行目 マシン名（利用者が付けた表示名を優先。無ければ検出した名前）／ 3行目 MAC から引いたメーカー名
        name = d["label"] or d["name"]
        room = CHIP_W - 32 - 10   # 全角は半角の倍の幅なので、文字数でなく実際の幅で切る
        c.create_text(tx, y + CHIP_H * 0.20, anchor="w", text=self._fit(d["ip"] or d["mac"], "bold", room),
                      fill=TEXT, font=(FONT, 9, "bold"), tags=(tag,))
        # 右上のバッジ: 報告の中に注意が要る項目があれば橙の「!」、報告が届いている機器は青い点（文字の領域は使わない）
        if d["alerts"]:
            c.create_oval(x + CHIP_W - 20, y + 4, x + CHIP_W - 4, y + 20, fill=COLORS["warn"], outline="", tags=(tag,))
            c.create_text(x + CHIP_W - 12, y + 12, text="!", fill=INK, font=(FONT, 9, "bold"), tags=(tag,))
        elif d["reporting"]:
            c.create_oval(x + CHIP_W - 13, y + 7, x + CHIP_W - 6, y + 14, fill="#6c8cff", outline="", tags=(tag,))
        c.create_text(tx, y + CHIP_H * 0.50, anchor="w", text=self._fit(name, "normal", room) if name else "（名前なし）",
                      fill=TEXT if name else MUTED, font=(FONT, 9), tags=(tag,))
        c.create_text(tx, y + CHIP_H * 0.80, anchor="w",
                      text=self._fit(short_vendor(d["vendor"]) or "メーカー不明", "small", room),
                      fill=MUTED, font=(FONT, 8), tags=(tag,))
        # 動かさずに離せば詳細、動かして離せばカテゴリの移動。触れると枠が明るくなる
        c.tag_bind(tag, "<Button-1>", lambda e, m=d["mac"], n=label: self._drag_start(e, m, n))
        c.tag_bind(tag, "<Button-3>", lambda e, m=d["mac"]: self.device_menu(e, m))
        c.tag_bind(tag, "<Enter>", lambda e: (c.itemconfigure(rect, outline="#6c8cff", width=2),
                                              c.configure(cursor="hand2")))
        c.tag_bind(tag, "<Leave>", lambda e: (
            c.itemconfigure(rect, outline=edge, width=2 if bad else 1),
            c.configure(cursor="")))

    def draw(self):
        c = self.canvas
        c.delete("all")
        s = self.snap
        width = max(c.winfo_width(), 700)
        by_ip = {d["ip"]: d for d in s["devices"]}
        devs = s["devices"]

        # 集計タイル
        y = 16
        n_down = sum(1 for d in devs if d["critical"] and d["status"] == "down")
        n_warn = sum(1 for d in devs if d["critical"] and not d["icmp_blocked"] and d["status"] in ("warn", "arp"))
        n_off = sum(1 for d in devs if d["status"] == "off")
        n_ok = len(devs) - n_down - n_warn - n_off
        tiles = [(len(devs), "監視中の機器", TEXT), (n_ok, "正常", COLORS["up"]),
                 (n_warn, "注意", COLORS["warn"]), (n_down, "停止（異常）", COLORS["down"]),
                 (n_off, "電源OFF（通常）", COLORS["off"])]
        tw = min(190, (width - 40 - 12 * (len(tiles) - 1)) // len(tiles))
        for i, (num, label, color) in enumerate(tiles):
            self._tile(20 + i * (tw + 12), y, tw, 68, num, label, color)
        y += 68 + 26

        # 経路: この PC → GW → ルータ… → 外部
        self._section_title(y, "経路")
        y += 34
        chain = [("この監視PC\n" + ", ".join(s["this_pc"]), COLORS["seen"])]
        if s["hops"]:
            for h in s["hops"]:
                if h["ip"] is None:
                    chain.append(("応答なし（ルータ）", COLORS["off"]))
                else:
                    d = by_ip.get(h["ip"])
                    name = h.get("name") or ""
                    if len(name) > 24:   # 枠に収まるよう、先頭を残して省く
                        name = name[:23] + "…"
                    org = (h.get("org") or "")[:24]
                    chain.append(("\n".join(x for x in (h["ip"], name, org) if x), COLORS[d["status"]] if d else COLORS["seen"]))
            chain.append(("外部 " + self.s.trace_target, COLORS["seen"]))
        else:
            for gw in s["gateways"]:
                d = by_ip.get(gw)
                chain.append(("GW\n" + gw, COLORS[d["status"]] if d else COLORS["seen"]))
            chain.append(("（初回調査で外部までの経路を取得）", COLORS["off"]))
        x, bw, bh = 20, 156, 54
        for i, (label, color) in enumerate(chain):
            if x + bw > width - 20:
                x, y = 20, y + bh + 16
            self._node(x, y, bw, bh, color, label)
            if i < len(chain) - 1:
                c.create_line(x + bw + 3, y + bh / 2, x + bw + 17, y + bh / 2, fill=MUTED, arrow="last")
            x += bw + 22
        y += bh + 30

        # 機器: カテゴリごと（並びは利用者が決めた順）。自作のカテゴリは空でも出す（移し先になる）
        self._sections = []
        self._chip_seq = 0
        for cat in s["categories"]:
            items = sorted((d for d in devs if d["category"] == cat["id"]),
                           key=lambda d: tuple(int(p) for p in d["ip"].split(".")) if d["ip"] else (0,))
            if not items and cat["builtin"]:
                continue
            top = y - 8
            bad = sum(1 for d in items if d["critical"] and d["status"] == "down")
            self._section(y, width, cat, len(items), bad)
            y += 42
            per_row = max(1, (width - 40) // (CHIP_W + GAP))
            for i, d in enumerate(items):
                self._chip(20 + (i % per_row) * (CHIP_W + GAP), y + (i // per_row) * (CHIP_H + GAP), d)
            rows = (len(items) + per_row - 1) // per_row
            if not items:
                self._round(20, y, width - 20, y + CHIP_H, 10, fill="", outline=EDGE, dash=(4, 3))
                c.create_text(width / 2, y + CHIP_H / 2, text="ここへ機器をドラッグ", fill=MUTED, font=(FONT, 9))
                rows = 1
            y += rows * (CHIP_H + GAP) + 18
            self._sections.append((top, y - 6, cat["id"]))
        c.configure(scrollregion=(0, 0, width, y + 10))

    # ---- カテゴリの編集 ---------------------------------------------
    def _ask_name(self, title, prompt, initial=""):
        name = simpledialog.askstring(title, prompt, initialvalue=initial, parent=self.root)
        name = (name or "").strip()
        return name[:MAX_CATEGORY_NAME] if name else None

    def add_category(self):
        name = self._ask_name("カテゴリ追加", "カテゴリの名称（例: 受付システム）")
        if name:
            self.engine.store.add_category(name)
            self.refresh()

    def rename_category(self, cat_id):
        cat = next((c for c in self.snap["categories"] if c["id"] == cat_id), None)
        if not cat:
            return
        name = self._ask_name("名称の変更", "新しい名称", cat["name"])
        if name and name != cat["name"]:
            self.engine.store.rename_category(cat_id, name)
            self.refresh()

    def category_menu(self, event, cat_id):
        cat = next((c for c in self.snap["categories"] if c["id"] == cat_id), None)
        if not cat or cat["builtin"]:
            return   # 最初から用意されたカテゴリは消せない（名称は変えられる）
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label="このカテゴリを削除", command=lambda: self.delete_category(cat_id))
        menu.tk_popup(event.x_root, event.y_root)

    def delete_category(self, cat_id):
        cat = next((c for c in self.snap["categories"] if c["id"] == cat_id), None)
        if cat and messagebox.askyesno(
                "カテゴリの削除", "「%s」を削除します。中の機器は自動の振り分けに戻ります。\n\n実行しますか？" % cat["name"]):
            self.engine.store.delete_category(cat_id)
            self.refresh()

    # ---- ドラッグで機器を移す --------------------------------------
    def _drag_start(self, event, mac, label):
        self._drag = {"mac": mac, "label": label, "x": event.x, "y": event.y, "moved": False}

    def _category_at(self, y):
        hit = None
        for top, bottom, cat_id in self._sections:
            if top <= y < bottom:
                hit = cat_id
        return hit

    def _drag_move(self, event):
        d = self._drag
        if not d:
            return
        if not d["moved"] and abs(event.x - d["x"]) < DRAG_MIN and abs(event.y - d["y"]) < DRAG_MIN:
            return
        d["moved"] = True
        c = self.canvas
        x, y = c.canvasx(event.x), c.canvasy(event.y)
        c.delete("ghost", "drop")   # 巡回の更新で消えていても、動かすたびに描き直す
        target = self._category_at(y)
        for top, bottom, cat_id in self._sections:
            if cat_id == target:
                c.create_rectangle(14, top, c.winfo_width() - 14, bottom, outline="#6c8cff",
                                   dash=(4, 3), tags=("drop",))
        c.create_rectangle(x - 70, y - 16, x + 70, y + 16, fill=CHIP_BASE, outline="#6c8cff", tags=("ghost",))
        c.create_text(x, y, text=self._fit(d["label"], "bold", 126), fill=TEXT, font=(FONT, 9, "bold"),
                      tags=("ghost",))
        c.configure(cursor="fleur")

    def _drag_end(self, event):
        d, self._drag = self._drag, None
        c = self.canvas
        c.delete("ghost", "drop")
        c.configure(cursor="")
        if not d:
            return
        if not d["moved"]:
            self.detail(d["mac"])
            return
        target = self._category_at(c.canvasy(event.y))
        dev = next((x for x in self.snap["devices"] if x["mac"] == d["mac"]), None)
        if target is not None and dev and dev["category"] != target:   # 元と同じ場所なら何もしない
            self.engine.move_device(d["mac"], target)
            self.refresh()

    def _section_title(self, y, title):
        self.canvas.create_text(20, y, anchor="nw", text=title, fill=TEXT, font=(FONT, 11, "bold"))

    # ---- コピー（障害内容など、画面に出ている内容を文字として取り出す） ---------------
    def to_clipboard(self, text, button=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()   # 終了後も貼り付けられるよう、クリップボードへ確定させる
        if button is not None:
            old = button.cget("text")
            button.config(text="コピーしました ✓")
            self.root.after(1500, lambda: button.winfo_exists() and button.config(text=old))

    def _details_for(self):
        return {d["mac"]: (self.engine.inventory(d["mac"]), self.engine.required(d["mac"]))
                for d in self.snap["devices"]}

    def status_text(self):
        return status_report(self.snap, self._details_for(), time.time(), self.info.cget("text"))

    def copy_status(self):
        self.to_clipboard(self.status_text(), self.btn_copy)

    def device_text(self, mac):
        d = next((x for x in self.snap["devices"] if x["mac"] == mac), None)
        if d is None:
            return ""
        return device_report(d, self.engine.inventory(mac), self.engine.required(mac), time.time(),
                             self.engine.network_stats(mac), self.engine.changes(mac))

    def copy_device(self, mac, button=None):
        self.to_clipboard(self.device_text(mac), button)

    def _menu(self):
        return tk.Menu(self.root, tearoff=0, bg=CARD, fg=TEXT, activebackground="#33406a", activeforeground=TEXT)

    def device_menu(self, event, mac):
        menu = self._menu()
        menu.add_command(label="この機器の情報をコピー", command=lambda: self.copy_device(mac))
        menu.add_command(label="詳細を開く", command=lambda: self.detail(mac))
        menu.add_command(label="この機器を削除", command=lambda: self.remove_device(mac))
        menu.tk_popup(event.x_root, event.y_root)

    def remove_device(self, mac):
        d = next((x for x in self.snap["devices"] if x["mac"] == mac), None)
        if d is None or not messagebox.askyesno(
                "net_view", "「%s」の記録を削除します。\n報告・必須の印・変更履歴も消えます。元には戻せません。\n\n"
                "いまもネットワークにいる機器は、次の巡回でまた現れます。\n\n実行しますか？" % _device_label(d),
                icon="warning", default="no"):
            return
        if not self.engine.remove_device(mac):
            messagebox.showwarning("net_view", "この機器は削除できません（すでに無い、またはこの PC 自身です）。")
            return
        self.refresh()

    def _selectable(self, parent, text, fg=TEXT, width=48, font=None, bg=BG):
        """選択してコピーできる読み取り専用の文字（見出しの部品では選択できないため）。"""
        lines = sum(max(1, -(-sum(2 if ord(ch) > 255 else 1 for ch in ln) // width)) for ln in text.split("\n"))
        box = tk.Text(parent, width=width, height=lines, bg=bg, fg=fg, relief="flat", borderwidth=0,
                      highlightthickness=0, wrap="word", font=font or (FONT, 9), cursor="xterm",
                      selectbackground="#33406a", selectforeground=TEXT, inactiveselectbackground="#33406a")
        box.insert("1.0", text)
        box.config(state="disabled")
        self._copy_bindings(box)
        return box

    def _copy_bindings(self, box):
        """クリックで選択でき、Ctrl+C と右クリックでコピーできるようにする（読み取り専用の Text 用）。"""
        def selected():
            try:
                return box.get("sel.first", "sel.last")
            except tk.TclError:
                return ""

        def menu(event):
            box.focus_set()
            m = self._menu()
            m.add_command(label="選択をコピー", command=lambda: self.to_clipboard(selected()),
                          state="normal" if selected() else "disabled")
            m.add_command(label="すべてコピー", command=lambda: self.to_clipboard(box.get("1.0", "end-1c")))
            m.tk_popup(event.x_root, event.y_root)
        box.bind("<Button-1>", lambda e: box.focus_set(), add="+")
        box.bind("<Button-3>", menu)
        box.bind("<Control-a>", lambda e: (box.tag_add("sel", "1.0", "end-1c"), "break")[1])
        box.bind("<Control-c>", lambda e: (self.to_clipboard(selected() or box.get("1.0", "end-1c")), "break")[1])

    def detail(self, mac):
        d = next((x for x in self.snap["devices"] if x["mac"] == mac), None)
        if not d:
            return
        old = self._details.get(mac)
        if old is not None and old.winfo_exists():
            old.lift()
            return
        win = tk.Toplevel(self.root)
        self._details[mac] = win
        win.title("機器の詳細")
        win.geometry("820x680")   # 低い画面でも収まるよう、内容はタブに分ける
        win.configure(bg=BG)
        _dark_titlebar(win)
        bottom = ttk.Frame(win, padding=(16, 8))
        bottom.pack(side="bottom", fill="x")   # 保存は、どのタブを見ていても押せるよう下に固定する
        inv = self.engine.inventory(mac)
        warns = [l for l in inventory_summary(inv, time.time(), self.engine.required(mac)) if l.startswith("⚠")] if inv else []
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        tab_alert, tab_main, tab_run, tab_chg, tab_hist = (ttk.Frame(nb, padding=14) for _ in range(5))
        if inv is not None:   # 注意は、専用のタブに出す（先頭。あるときは、ここから開く）
            nb.add(tab_alert, text="アラート" + (" ⚠%d" % len(warns) if warns else ""))
            self._selectable(tab_alert, "\n".join(warns) or "アラートはありません", width=104).pack(fill="x")
        nb.add(tab_main, text="概要")
        nb.add(tab_run, text="動作しているもの")
        nb.select(tab_alert if warns else tab_main)   # 注意が無いときは、概要から開く
        nb.add(tab_chg, text="変更履歴")
        nb.add(tab_hist, text="応答の履歴")
        rows = device_rows(d)
        same = same_name_text(self.engine.same_name_devices(mac), time.time())
        if same:
            rows.append(("同じ名前の記録", same))
        f = tab_main
        tk.Label(f, text="●", bg=BG, fg=COLORS[d["status"]], font=(FONT, 12)).grid(row=0, column=0, sticky="w")
        tk.Label(f, text=_device_label(d), bg=BG, fg=TEXT, wraplength=400, justify="left",
                 font=(FONT, 13, "bold")).grid(row=0, column=1, sticky="w", padx=8, pady=(0, 8))
        for i, (k, v) in enumerate(rows, start=1):
            ttk.Label(f, text=k, foreground=MUTED).grid(row=i, column=0, sticky="nw", pady=2)
            self._selectable(f, v, width=52).grid(row=i, column=1, sticky="nw", padx=8, pady=2)
        r = len(rows) + 1
        ttk.Label(f, text="根拠", foreground=MUTED).grid(row=r, column=0, sticky="nw")
        self._selectable(f, "\n".join(d["evidence"]) or "-", width=52).grid(row=r, column=1, sticky="nw", padx=8)

        ttk.Label(f, text="カテゴリ", foreground=MUTED).grid(row=r + 1, column=0, sticky="w", pady=10)
        cats = list(self.snap["categories"])   # 開いている間にカテゴリが変わっても、選んだ時点の id で保存する
        combo = ttk.Combobox(f, values=["（自動に戻す）"] + [c["name"] for c in cats], state="readonly", width=28)
        pos = next((i + 1 for i, c in enumerate(cats) if c["id"] == d["category"]), 0) if d["overridden"] else 0
        combo.current(pos)   # 名称が重なっても取り違えないよう、位置で選ぶ
        combo.grid(row=r + 1, column=1, sticky="w", padx=8)
        ttk.Label(f, text="表示名", foreground=MUTED).grid(row=r + 2, column=0, sticky="w", pady=4)
        label = ttk.Entry(f, width=40)
        label.insert(0, d["label"])
        label.grid(row=r + 2, column=1, sticky="w", padx=8)
        ttk.Label(f, text="役割・止まったときの影響", foreground=MUTED, wraplength=120).grid(
            row=r + 3, column=0, sticky="w")
        note = ttk.Entry(f, width=40)
        note.insert(0, d["note"])
        note.grid(row=r + 3, column=1, sticky="w", padx=8)

        def save():
            i = combo.current()
            if not self.engine.move_device(mac, cats[i - 1]["id"] if i > 0 else None):
                messagebox.showwarning("net_view", "選んだカテゴリはすでにありません。選び直してください。", parent=win)
                return
            self.engine.store.set_label(mac, label.get()[:MAX_LABEL])
            self.engine.store.set_note(mac, note.get())
            win.destroy()
            self.refresh()

        def remove():
            if not messagebox.askyesno("net_view", "「%s」の記録を削除します。\n報告・必須の印・変更履歴も消えます。元には戻せません。\n\n"
                                       "いまもネットワークにいる機器は、次の巡回でまた現れます。\n\n実行しますか？" % _device_label(d),
                                       parent=win, icon="warning", default="no"):
                return
            if not self.engine.remove_device(mac):
                messagebox.showwarning("net_view", "この機器は削除できません（すでに無い、またはこの PC 自身です）。", parent=win)
                return
            win.destroy()
            self.refresh()

        ttk.Button(bottom, text="保存", style="Accent.TButton", command=save).pack(side="right")
        ttk.Button(bottom, text="閉じる", command=win.destroy).pack(side="right", padx=8)
        copy_btn = ttk.Button(bottom, text="全部コピー")
        copy_btn.config(command=lambda: self.copy_device(mac, copy_btn))
        copy_btn.pack(side="right")
        ttk.Button(bottom, text="この機器を削除", command=remove).pack(side="right", padx=8)
        tk.Label(bottom, text="※ 保存するのは、カテゴリ・表示名・役割です", bg=BG, fg=MUTED,
                 font=(FONT, 8)).pack(side="left")
        self._run_tab(tab_run, mac)
        self._text_tab(tab_chg, format_changes(self.engine.changes(mac)), FONT)
        self._text_tab(tab_hist, "\n".join(
            "%s  %s  %s" % (_fmt_ts(h["ts"]), "OK " if h["ok"] else "NG ", h["method"])
            for h in self.engine.history(mac, 30)), "Consolas")

    def _run_tab(self, tab, mac):
        """動いているものの一覧。ダブルクリックで「必須」（止まったら困るもの）の印を付け外しする。"""
        inv = self.engine.inventory(mac)
        required = set(self.engine.required(mac))
        holder = tk.Frame(tab, bg=BG)   # 見出しの文字（選択してコピーできる）を入れ替えながら置く場所
        holder.pack(fill="x", pady=(0, 6))

        def show_head():
            for w in holder.winfo_children():
                w.destroy()
            self._selectable(holder, "\n".join(inventory_summary(inv, time.time(), required)),
                             width=104).pack(fill="x")
        show_head()
        if inv is None:
            return
        tk.Label(tab, text="ダブルクリックで「必須」(★) を切り替え。必須のものが止まる・見当たらなくなると、カードに警告が出ます。",
                 bg=BG, fg=MUTED, anchor="w", justify="left", wraplength=740, font=(FONT, 8)).pack(side="bottom", fill="x", pady=(6, 0))
        wrap = ttk.Frame(tab)
        wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("req", "kind", "name", "state"), show="headings", selectmode="extended")
        for col, text, width, stretch in (("req", "必須", 56, False), ("kind", "種別", 84, False),
                                          ("name", "名前", 210, False), ("state", "状態・内容", 420, True)):
            tree.heading(col, text=text, anchor="w")
            tree.column(col, width=width, minwidth=width, stretch=stretch, anchor="center" if col == "req" else "w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        items = {}
        tree.tag_configure("bad", foreground=COLORS["warn"])
        rows = inventory_rows(inv, time.time(), required, self.engine.network_stats(mac))
        needed = {(k, key) for k, key, _ in required_problems(inv[1], required)}   # 必須なのに止まっているもの
        flagged = {(r[0], r[1]): is_problem_row(r[0], r[4]) or (r[0], r[1]) in needed for r in rows}
        rows.sort(key=lambda r: not flagged[(r[0], r[1])])   # 注意が要る行を先頭へ（並びは元の順を保つ）
        for kind, key, on, name, state in rows:
            bad = flagged[(kind, key)]
            iid = tree.insert("", "end", values=("★" if on else "", ("⚠ " if bad else "") + ITEM_LABEL[kind], name, state),
                              tags=("bad",) if bad else ())
            items[iid] = (kind, key)

        def toggle(event):
            iid = tree.identify_row(event.y)
            kind, key = items.get(iid, (None, None))
            if kind is None or kind in ("software", "version", "metric", "check"):
                return
            on = (kind, key) not in required
            self.engine.set_required(mac, kind, key, on)
            (required.add if on else required.discard)((kind, key))
            tree.set(iid, "req", "★" if on else "")
            show_head()
            self.refresh()   # カードの警告も更新する
        tree.bind("<Double-1>", toggle)

        def rows_text(only_selected):
            ids = tree.selection() if only_selected and tree.selection() else tree.get_children()
            # 種別の前の ⚠ は画面の目印。コピーには入れない（従来と同じ列の内容にする）
            return "\n".join("\t".join(str(x).removeprefix("⚠ ") if n == 1 else str(x)
                                       for n, x in enumerate(tree.item(i, "values"))) for i in ids)

        def tree_menu(event):
            iid = tree.identify_row(event.y)
            if iid and iid not in tree.selection():
                tree.selection_set(iid)
            m = self._menu()
            m.add_command(label="選択した行をコピー", command=lambda: self.to_clipboard(rows_text(True)))
            m.add_command(label="一覧をすべてコピー", command=lambda: self.to_clipboard(rows_text(False)))
            m.tk_popup(event.x_root, event.y_root)
        tree.copy_selection = lambda: self.to_clipboard(rows_text(True))   # Ctrl+C と右クリックのメニューが呼ぶ処理
        tree.bind("<Button-3>", tree_menu)
        tree.bind("<Control-c>", lambda e: tree.copy_selection())
        tree.bind("<Control-a>", lambda e: (tree.selection_set(tree.get_children()), "break")[1])

    def _text_tab(self, tab, text, family):
        """読み取り専用の文章をタブへ入れる（長ければスクロール）。"""
        box = tk.Text(tab, bg=CARD, fg=TEXT, relief="flat", font=(family, 9), wrap="word",
                      highlightthickness=1, highlightbackground=EDGE)
        sb = ttk.Scrollbar(tab, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        box.insert("end", text)
        box.config(state="disabled")
        self._copy_bindings(box)

    def quit(self):
        self.root.destroy()
