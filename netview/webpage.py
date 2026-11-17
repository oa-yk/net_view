"""ブラウザ画面の HTML（外部のライブラリは使わない）。機器から届く文字は、すべて textContent で入れる。"""

PAGE = r"""<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>net_view</title>
<style>
:root{--bg:#0f1420;--head:#151b2b;--card:#1c2336;--chip:#262f48;--edge:#2b3550;--text:#e8ecf6;--muted:#8c97b5;--ink:#0b1020;
--up:#34d399;--arp:#fbbf24;--warn:#fb923c;--down:#f87171;--off:#6b7592;--seen:#60a5fa;--accent:#3b6fe0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Meiryo UI","Yu Gothic UI",system-ui,sans-serif}
button{font:inherit;color:var(--text);background:var(--card);border:1px solid var(--edge);border-radius:6px;padding:6px 14px;cursor:pointer}
button:hover{background:#27324f}button:disabled{opacity:.5;cursor:default}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.primary:hover{background:#5385f0}
input,select{font:inherit;color:var(--text);background:var(--card);border:1px solid var(--edge);border-radius:6px;padding:6px 8px}
header{background:var(--head);padding:12px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;position:sticky;top:0;z-index:5}
.badge{color:var(--ink);font-weight:700;font-size:16px;padding:4px 16px;border-radius:6px}
.info{color:var(--muted);font-size:12px;flex:1;min-width:200px}.info.bad{color:var(--down)}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.legend{background:var(--head);padding:0 16px 10px;color:var(--muted);font-size:12px;display:flex;flex-wrap:wrap;gap:4px 14px}
main{padding:16px 20px 60px}
.tiles{display:flex;gap:12px;flex-wrap:wrap}
.tile{flex:1;min-width:130px;max-width:190px;background:var(--card);border:1px solid var(--edge);border-radius:10px;padding:10px 14px}
.tile b{display:block;font-size:26px;line-height:1.2}.tile span{color:var(--muted);font-size:12px}
h2{font-size:15px;margin:26px 0 10px;display:flex;align-items:center;gap:8px}
h2 .n{color:var(--muted);font-weight:400;font-size:12px}h2 .x{margin-left:4px;padding:0 8px;font-size:12px}
.route{display:flex;flex-wrap:wrap;align-items:center;gap:6px 22px}
.node{border:2px solid var(--seen);background:var(--card);border-radius:12px;padding:8px 10px;min-width:140px;text-align:center;font-weight:700;font-size:12px;white-space:pre-line;overflow-wrap:anywhere;position:relative}
.node:not(:last-child)::after{content:"→";position:absolute;right:-19px;top:50%;transform:translateY(-50%);color:var(--muted);font-weight:400}
.sec{border:1px dashed transparent;border-radius:10px;padding:2px 6px 8px;margin:0 -6px}
.sec.over{border-color:#6c8cff;background:#6c8cff14}
.grid{display:flex;flex-wrap:wrap;gap:8px;min-height:50px}
.empty{flex:1;border:1px dashed var(--edge);border-radius:10px;color:var(--muted);text-align:center;padding:20px}
.chip{width:186px;background:var(--chip);border:1px solid var(--edge);border-radius:10px;padding:8px 10px 8px 30px;position:relative;cursor:pointer;
overflow:hidden;user-select:none}
.chip:hover{border-color:#6c8cff}.chip.dragging{opacity:.4}
.chip .dot{position:absolute;left:10px;top:50%;width:11px;height:11px;margin-top:-5px;border-radius:50%}
.chip .t{font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.chip .s{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.chip .v{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.chip .b{position:absolute;right:4px;top:4px;width:16px;height:16px;border-radius:50%;background:var(--warn);color:var(--ink);font-size:11px;font-weight:700;text-align:center;line-height:16px}
.chip .r{position:absolute;right:6px;top:7px;width:7px;height:7px;border-radius:50%;background:#6c8cff}
.modal{position:fixed;inset:0;background:#000a;display:flex;align-items:flex-start;justify-content:center;padding:3vh 10px;z-index:20;overflow:auto}
.dlg{background:var(--bg);border:1px solid var(--edge);border-radius:12px;width:min(920px,100%);display:flex;flex-direction:column;max-height:94vh}
.banner{background:var(--warn);color:var(--ink);font-weight:700;padding:8px 14px;margin:10px 10px 0;border-radius:6px;white-space:pre-wrap}
.tabs{display:flex;gap:2px;margin:10px 10px 0;border-bottom:1px solid var(--edge)}
.tab{background:var(--head);color:var(--muted);border:0;border-radius:6px 6px 0 0;padding:8px 16px}.tab.on{background:var(--card);color:var(--text)}
.pane{padding:14px;overflow:auto;flex:1;min-height:280px}
.foot{padding:10px 14px;border-top:1px solid var(--edge);display:flex;gap:8px;align-items:center}.foot .note{color:var(--muted);font-size:12px;flex:1}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px}.kv>:nth-child(odd){color:var(--muted)}
.kv>*{overflow-wrap:anywhere;user-select:text}
table{border-collapse:collapse;width:100%}th{color:var(--muted);text-align:left;font-weight:400;padding:4px 8px;position:sticky;top:0;background:var(--head)}
td{padding:4px 8px;border-top:1px solid var(--edge);vertical-align:top;overflow-wrap:anywhere}
td:nth-child(2){white-space:nowrap}tr.bad td{color:var(--warn)}tr.sel td{background:#33406a}tr.row{cursor:default}td.req{text-align:center;cursor:pointer;width:44px;user-select:none}
pre{white-space:pre-wrap;margin:0;font:13px/1.5 Consolas,monospace;user-select:text}
.hint{color:var(--muted);font-size:12px;margin-top:8px}
.sum{white-space:pre-wrap;margin-bottom:10px;user-select:text}
.toast{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);background:var(--card);border:1px solid var(--edge);padding:8px 16px;border-radius:8px;z-index:30}
@media (max-width:600px){.chip{width:calc(50% - 4px)}.actions button{padding:6px 10px}}
</style>
</head>
<body>
<header>
  <span class="badge" id="badge">…</span>
  <div class="info" id="info"></div>
  <div class="actions">
    <button class="primary" id="bScan">今すぐ巡回</button>
    <button id="bCopy">状況をコピー</button>
    <button id="bCat">カテゴリ追加</button>
    <button id="bSurvey">初回調査（経路を追う）</button>
  </div>
</header>
<div class="legend" id="legend"></div>
<main>
  <div class="tiles" id="tiles"></div>
  <h2>経路</h2><div class="route" id="route"></div>
  <div id="cats"></div>
</main>
<div id="modalRoot"></div>
<script>
"use strict";
const $ = id => document.getElementById(id);
const el = (tag, attrs, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "style") e.style.cssText = v; else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null) e.append(c);
  return e;
};
let META = null, STATE = null, STATE_KEY = "", OPEN = null, PREV_OVERALL = "ok";

async function api(path, body) {
  const opt = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json", "X-NV": "1"}, body: JSON.stringify(body)};
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok && !data.error) data.error = "HTTP " + r.status;
  return data;
}
function toast(text) {
  const t = el("div", {class: "toast"}, text); document.body.append(t); setTimeout(() => t.remove(), 2200);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast("コピーしました ✓"); return; } catch (e) {}
  const ta = el("textarea", {style: "position:fixed;left:-1000px"}); ta.value = text; document.body.append(ta); ta.select();   // http でも使える方法
  let ok = false; try { ok = document.execCommand("copy"); } catch (e) {}
  ta.remove(); toast(ok ? "コピーしました ✓" : "コピーできませんでした（文字を選んで Ctrl+C してください）");
}
const sortIp = (a, b) => {
  const k = d => (d.ip ? d.ip.split(".").map(Number) : [0]);
  const x = k(a), y = k(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0); }
  return 0;
};

// ---- 一覧 ----------------------------------------------------------------
function render() {
  const s = STATE, M = META;
  const badge = $("badge");
  badge.textContent = "● " + s.overall_text + (s.ng ? " " + s.ng : "");
  badge.style.background = M.overall_color[s.overall];
  document.title = "net_view - " + s.overall_text + (s.ng ? " " + s.ng : "");
  let msg = "最終巡回 " + s.last_scan + "　／　次回 " + s.next_scan;
  if (s.scanning) msg = "巡回中…　／　" + msg;
  if (s.blind) msg += "　／　この機器のネットワークに接続できていないため観測不能（機器の停止ではありません）";
  if (s.scan_error) msg += "　／　巡回エラー: " + s.scan_error;
  if (s.rx_error) msg += "　／　" + s.rx_error;
  const info = $("info"); info.textContent = msg; info.className = "info" + (s.blind || s.scan_error || s.rx_error ? " bad" : "");
  $("bScan").disabled = s.scanning; $("bSurvey").disabled = s.scanning;

  $("tiles").replaceChildren(...[["all", "監視中の機器", "var(--text)"], ["ok", "正常", "var(--up)"], ["warn", "注意", "var(--warn)"],
    ["down", "停止（異常）", "var(--down)"], ["off", "電源OFF（通常）", "var(--off)"]].map(([k, label, color]) =>
    el("div", {class: "tile"}, el("b", {style: "color:" + color}, String(s.tiles[k])), el("span", {}, label))));

  const chain = [["この監視機器\n" + s.this_pc.join(", "), M.colors.seen]];
  const byIp = {}; s.devices.forEach(d => { byIp[d.ip] = d; });
  if (s.hops.length) {
    s.hops.forEach(h => chain.push(h.ip == null ? ["応答なし（ルータ）", M.colors.off] : [[h.ip, h.name, h.org].filter(Boolean).join("\n"), byIp[h.ip] ? M.colors[byIp[h.ip].status] : M.colors.seen]));
    chain.push(["外部 " + s.trace_target, M.colors.seen]);
  } else {
    s.gateways.forEach(g => chain.push(["GW\n" + g, byIp[g] ? M.colors[byIp[g].status] : M.colors.seen]));
    chain.push(["（初回調査で外部までの経路を取得）", M.colors.off]);
  }
  $("route").replaceChildren(...chain.map(([t, c]) => el("div", {class: "node", style: "border-color:" + c}, t)));

  const root = $("cats"); const frag = [];
  for (const cat of s.categories) {
    const items = s.devices.filter(d => d.category === cat.id).sort(sortIp);
    if (!items.length && cat.builtin) continue;
    const bad = items.filter(d => d.critical && d.status === "down").length;
    const head = el("h2", {}, cat.name, el("span", {class: "n"}, items.length + " 台" + (bad ? "　停止 " + bad : "")),
      el("button", {class: "x", title: "名称を変更", onclick: () => renameCat(cat)}, "名称変更"),
      cat.builtin ? null : el("button", {class: "x", title: "このカテゴリを削除", onclick: () => deleteCat(cat)}, "削除"));
    const grid = el("div", {class: "grid"}, items.length ? items.map(chip) : el("div", {class: "empty"}, "ここへ機器をドラッグ"));
    const sec = el("div", {class: "sec"}, head, grid);
    sec.addEventListener("dragover", e => { e.preventDefault(); sec.classList.add("over"); });
    sec.addEventListener("dragleave", () => sec.classList.remove("over"));
    sec.addEventListener("drop", async e => {
      e.preventDefault(); sec.classList.remove("over");
      const mac = e.dataTransfer.getData("text/plain"); const dev = s.devices.find(d => d.mac === mac);
      if (dev && dev.category !== cat.id) { await api("/api/move", {mac, category: cat.id}); await load(true); }
    });
    frag.push(sec);
  }
  root.replaceChildren(...frag);

  const legend = $("legend");
  if (!legend.children.length) {
    for (const k of ["up", "arp", "warn", "down", "off"]) legend.append(el("span", {}, el("span", {style: "color:" + M.colors[k]}, "● "), M.status[k]));
    legend.append(el("span", {style: "margin-left:auto"}, "カードをドラッグしてカテゴリへ移動 ／ クリックで詳細"));
  }
  if (s.overall === "ng" && PREV_OVERALL !== "ng") notifyDown(s);
  PREV_OVERALL = s.overall;
}
function chip(d) {
  const name = d.label || d.name;
  const c = el("div", {class: "chip", draggable: "true", title: d.mac, style:
    "border-color:color-mix(in srgb," + META.colors[d.status] + " " + (d.status === "down" ? 70 : 38) + "%,var(--chip));background:color-mix(in srgb," + META.colors[d.status] + " " + (d.status === "down" ? 30 : 16) + "%,var(--chip))"},
    el("span", {class: "dot", style: "background:" + META.colors[d.status]}),
    d.alerts ? el("span", {class: "b", title: "注意が要る項目があります"}, "!") : (d.reporting ? el("span", {class: "r", title: "報告が届いています"}) : null),
    el("div", {class: "t"}, d.ip || d.mac), el("div", {class: "s", style: name ? "" : "color:var(--muted)"}, name || "（名前なし）"),
    el("div", {class: "v"}, d.vendor_short || "メーカー不明"));
  c.addEventListener("dragstart", e => { e.dataTransfer.setData("text/plain", d.mac); c.classList.add("dragging"); });
  c.addEventListener("dragend", () => c.classList.remove("dragging"));
  c.addEventListener("click", () => openDetail(d.mac));
  return c;
}
async function renameCat(cat) {
  const name = prompt("新しい名称", cat.name); if (name && name.trim() && name.trim() !== cat.name) { await api("/api/category", {op: "rename", id: cat.id, name}); load(true); }
}
async function deleteCat(cat) {
  if (confirm("「" + cat.name + "」を削除します。中の機器は自動の振り分けに戻ります。\n\n実行しますか？")) { await api("/api/category", {op: "delete", id: cat.id}); load(true); }
}
function notifyDown(s) {
  if (!("Notification" in window)) return;
  const show = () => { try { new Notification("net_view: 異常 " + s.ng, {body: "停止している機器があります"}); } catch (e) {} };
  if (Notification.permission === "granted") show(); else if (Notification.permission === "default") Notification.requestPermission().then(p => p === "granted" && show());
}
async function load(force) {
  try {
    if (!META) { const m = await api("/api/meta"); if (m.error) throw new Error(m.error); META = m; }
    const s = await api("/api/state");
    if (s.error) { $("info").textContent = "取得できません: " + s.error; $("info").className = "info bad"; return; }
    const key = JSON.stringify(s, (k, v) => (k === "now" ? undefined : v));
    STATE = s;
    if (force || key !== STATE_KEY) { STATE_KEY = key; render(); }
  } catch (e) {
    // 前段の認証（Cloudflare Access など）の有効期限が切れると、取得が別ドメインへの転送で失敗する。
    // その場合はページを読み直して、認証画面へ進ませる。サーバーが本当に落ちているときは、読み直さない。
    // 読み直しは1分に1回まで（ページだけ通して API だけ転送する構成でも、読み直しが続かないように）
    try {
      const p = await fetch("/api/meta", {redirect: "manual"});
      const last = Number(sessionStorage.getItem("nv_reload") || 0);
      if (p.type === "opaqueredirect" && Date.now() - last > 60000) { sessionStorage.setItem("nv_reload", String(Date.now())); location.reload(); return; }
    } catch (e2) {}
    $("info").textContent = "サーバーに接続できません"; $("info").className = "info bad";
  }
}
async function requestScan(kind) {
  const r = await api("/api/scan", {kind});
  if (!r.ok) toast("巡回中のため、依頼できませんでした。終わってからもう一度押してください。");
  setTimeout(() => load(true), 400);
}
$("bScan").onclick = () => requestScan("manual");
$("bSurvey").onclick = async () => {
  if (confirm("外部アドレス " + STATE.trace_target + " までの経路を追跡します（traceroute）。\n経路上のルータへ少数のパケットが送られます。他セグメントの機器は探索しません。\n\n実行しますか？")) {
    requestScan("survey");
  }
};
$("bCopy").onclick = async () => { const r = await api("/api/text/status"); if (r.text) copyText(r.text); };
$("bCat").onclick = async () => {
  const name = prompt("カテゴリの名称（例: 受付システム）"); if (name && name.trim()) { await api("/api/category", {op: "add", name}); load(true); }
};

// ---- 詳細 ----------------------------------------------------------------
async function openDetail(mac) {
  const d = await api("/api/device?mac=" + encodeURIComponent(mac));
  if (d.error) { toast(d.error); return; }
  OPEN = mac;
  const close = () => { OPEN = null; $("modalRoot").replaceChildren(); document.removeEventListener("keydown", onKey); };
  const onKey = e => { if (e.key === "Escape") close(); };
  document.addEventListener("keydown", onKey);
  const panes = {};
  // 種別ごとのタブ。導入ソフトとライブラリは、同じ種別の行を、キーで分ける
  const GROUPS = [["check", "点検"], ["service", "サービス"], ["task", "定期処理"], ["software", "導入ソフト"], ["lib", "ライブラリ"],
                  ["container", "コンテナ"], ["version", "バージョン"], ["metric", "負荷"]];
  const groupOf = it => it.kind === "software" && String(it.key).startsWith("lib|") ? "lib" : (GROUPS.some(g => g[0] === it.kind) ? it.kind : "other");
  const groups = d.reporting ? [...GROUPS, ["other", "その他"]].map(([g, t]) => [g, t, d.items.filter(it => groupOf(it) === g)]).filter(x => x[2].length) : [];
  const alertLabel = n => "アラート" + (n ? " ⚠" + n : "");
  const names = [...(d.reporting ? [["alert", alertLabel(d.warns.length)]] : []), ["main", "概要"],
                 ...groups.map(([g, t]) => ["g_" + g, t]), ["chg", "変更履歴"], ["hist", "応答の履歴"]];
  const tabs = el("div", {class: "tabs"});
  const body = el("div", {class: "pane"});
  const show = k => { [...tabs.children].forEach(b => b.classList.toggle("on", b.dataset.k === k)); body.replaceChildren(panes[k]); };
  const tabBtn = {};
  names.forEach(([k, t]) => { tabBtn[k] = el("button", {class: "tab", "data-k": k, onclick: () => show(k)}, t); tabs.append(tabBtn[k]); });
  const refreshTabs = () => groups.forEach(([g, t, items]) => {
    const n = items.filter(it => it.bad).length;
    tabBtn["g_" + g].textContent = t + (n ? " ⚠" + n : "");
  });

  // 概要
  const dev = d.device;
  const cat = el("select", {}, el("option", {value: ""}, "（自動に戻す）"), d.categories.map(c => el("option", {value: String(c.id)}, c.name)));
  if (dev.overridden) cat.value = String(dev.category);
  const label = el("input", {type: "text", maxlength: META.max_label, value: dev.label, size: 40});
  const note = el("input", {type: "text", value: dev.note, size: 40});
  const calm = lines => lines.filter(l => !l.startsWith("⚠")).join("\n");   // ⚠ の行は、アラートのタブに出す
  const sum = el("div", {class: "sum"}, calm(d.summary));
  const alertText = w => w.length ? w.join("\n") : "アラートはありません";
  panes.alert = el("pre", {}, alertText(d.warns));
  panes.main = el("div", {}, el("div", {style: "font-size:16px;font-weight:700;margin-bottom:10px"}, el("span", {style: "color:" + META.colors[dev.status]}, "● "), dev.title),
    sum,
    el("div", {class: "kv"}, d.rows.flatMap(([k, v]) => [el("div", {}, k), el("div", {}, v)]),
      d.same_name ? [el("div", {}, "同じ名前の記録"), el("div", {style: "white-space:pre-wrap;color:var(--warn)"}, d.same_name)] : [],
      el("div", {}, "根拠"), el("div", {style: "white-space:pre-wrap"}, d.evidence.join("\n") || "-"),
      el("div", {}, "カテゴリ"), cat, el("div", {}, "表示名"), label, el("div", {}, "役割・止まったときの影響"), note));

  // 種別ごとの一覧（選択・コピーは、全タブの行をまとめて扱う）
  const rows = [];
  const text = only => rows.filter(r => !only || r.tr.classList.contains("sel")).map(r => [r.it.required ? "★" : "", r.it.kind_label, r.it.name, r.it.state].join("\t")).join("\n");
  groups.forEach(([g, t, items]) => {
    const tb = el("tbody");
    items.forEach(it => {
      const req = el("td", {class: "req", title: "ダブルクリックで「必須」を切り替え"}, it.required ? "★" : "");
      const tr = el("tr", {class: "row" + (it.bad ? " bad" : "")}, req, el("td", {}, (it.bad ? "⚠ " : "") + it.name), el("td", {}, it.state));
      tr.addEventListener("click", e => {
        if (e.ctrlKey || e.metaKey) tr.classList.toggle("sel");
        else { rows.forEach(r => r.tr.classList.remove("sel")); tr.classList.add("sel"); }
      });
      req.addEventListener("dblclick", async () => {
        if (it.fixed) return;
        const on = !it.required; const r = await api("/api/required", {mac, kind: it.kind, key: it.key, on});
        if (!r.ok) return;
        it.required = on; req.textContent = on ? "★" : ""; load(true);
        const nd = await api("/api/device?mac=" + encodeURIComponent(mac));   // 必須にすると警告が変わるので、見出し・帯・行の色を取り直す
        if (nd.error || OPEN !== mac) return;
        sum.textContent = calm(nd.summary); panes.alert.textContent = alertText(nd.warns);
        if (tabBtn.alert) tabBtn.alert.textContent = alertLabel(nd.warns.length);
        const bad = new Map(nd.items.map(x => [x.kind + "|" + x.key, x.bad]));
        rows.forEach(r => { const b = bad.get(r.it.kind + "|" + r.it.key); if (b !== undefined) { r.it.bad = b; r.tr.classList.toggle("bad", b); } });
        refreshTabs();
      });
      rows.push({tr, it}); tb.append(tr);
    });
    panes["g_" + g] = el("div", {}, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "必須"), el("th", {}, "名前"), el("th", {}, "状態・内容"))), tb),
      el("div", {class: "hint"}, "「必須」の列をダブルクリックで ★ を切り替え。必須のものが止まる・見当たらなくなると、カードに警告が出ます。行をクリックで選択（Ctrl で複数）。"),
      el("div", {style: "margin-top:8px;display:flex;gap:8px"}, el("button", {onclick: () => copyText(text(true) || text(false))}, "選択した行をコピー"),
        el("button", {onclick: () => copyText(text(false))}, "一覧をすべてコピー")));
  });
  refreshTabs();
  panes.chg = el("pre", {}, d.changes);
  panes.hist = el("pre", {}, d.history.map(h => h.ts + "  " + (h.ok ? "OK " : "NG ") + "  " + h.method).join("\n") || "記録がありません");

  const save = async () => {
    const r = await api("/api/device/save", {mac, category: cat.value === "" ? null : Number(cat.value), label: label.value, note: note.value});
    if (!r.ok) { alert(r.error || "保存できませんでした"); return; }
    close(); load(true);
  };
  const copyBtn = el("button", {onclick: async () => { const r = await api("/api/text/device?mac=" + encodeURIComponent(mac)); if (r.text) copyText(r.text); }}, "全部コピー");
  const delBtn = el("button", {onclick: async () => {
    if (!confirm("「" + dev.title + "」の記録を削除します。\n報告・必須の印・変更履歴も消えます。元には戻せません。\n\nいまもネットワークにいる機器は、次の巡回でまた現れます。\n\n実行しますか？")) return;
    const r = await api("/api/device/delete", {mac});
    if (!r.ok) { alert(r.error || "削除できませんでした"); return; }
    close(); load(true);
  }}, "この機器を削除");
  const dlg = el("div", {class: "dlg"}, tabs, body,
    el("div", {class: "foot"}, el("span", {class: "note"}, "※ 保存するのは、カテゴリ・表示名・役割です"), delBtn, copyBtn, el("button", {onclick: close}, "閉じる"), el("button", {class: "primary", onclick: save}, "保存")));
  const modal = el("div", {class: "modal"}, dlg);
  modal.addEventListener("mousedown", e => { if (e.target === modal) close(); });
  $("modalRoot").replaceChildren(modal);
  const firstBad = groups.find(([g, t, items]) => items.some(it => it.bad));   // 注意があるときは、原因の種別から開く（点検が先頭）
  show(d.reporting && d.warns.length ? "alert" : firstBad ? "g_" + firstBad[0] : "main");
}

load(true);
setInterval(() => load(false), 5000);
</script>
</body>
</html>
"""
