const { invoke, listen } = window.__TAURI__ && window.__TAURI__.core
  ? { invoke: window.__TAURI__.core.invoke, listen: window.__TAURI__.event.listen }
  : { invoke: async () => ({}), listen: async () => () => {} };

const $ = (id) => document.getElementById(id);
const events = [];
let currentBuild = "1000";
let lastPopupAt = 0;
let popupTimer = null;
let webfilterRules = [];
let selfProtectRefreshTimer = null;
let eventFilter = "all";
let scanHistory = [];
let heuristicConfig = null;
let heuristicDefaults = null;
let quarantineItems = [];
let lastSpEventText = "";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(msg, isError = false) {
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " error" : "");
  el.textContent = msg;
  $("toastContainer").appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

async function call(cmd, args = {}) {
  const resp = await invoke("service_request", { cmd, args });
  if (resp && resp.ok === false) {
    throw new Error(resp.error || "服务返回错误");
  }
  return resp && resp.data ? resp.data : (resp || {});
}

/* ---------- WinUI 3 主题：跟随系统 / 浅色 / 深色 ---------- */
const THEME_KEY = "ses.ui.theme";
const darkMedia = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

function themePref() {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" || v === "system" ? v : "system";
  } catch (_) {
    return "system";
  }
}

function resolveTheme(pref) {
  if (pref === "light" || pref === "dark") return pref;
  return darkMedia && darkMedia.matches ? "dark" : "light";
}

function applyTheme(pref) {
  const resolved = resolveTheme(pref);
  document.documentElement.dataset.theme = resolved;
  const chip = $("themeChip");
  if (chip) chip.textContent = pref === "system" ? "跟随系统" : pref === "light" ? "浅色" : "深色";
  const map = { system: "themeSystem", light: "themeLight", dark: "themeDark" };
  Object.keys(map).forEach((key) => {
    const el = $(map[key]);
    if (el) el.checked = key === pref;
  });
}

function setThemePref(pref) {
  try {
    localStorage.setItem(THEME_KEY, pref);
  } catch (_) {}
  applyTheme(pref);
}

document.querySelectorAll('input[name="theme"]').forEach((radio) => {
  radio.addEventListener("change", () => {
    if (radio.checked) setThemePref(radio.value);
  });
});

if (darkMedia && darkMedia.addEventListener) {
  darkMedia.addEventListener("change", () => {
    if (themePref() === "system") applyTheme("system");
  });
}

/* ---------- 弹窗 ---------- */
function showPopup(title, message, meta, manual = false) {
  const now = Date.now();
  if (!manual && now - lastPopupAt < 2500) return;
  lastPopupAt = now;
  $("popupTitle").textContent = title;
  $("popupMessage").textContent = message;
  $("popupMeta").textContent = meta || "";
  $("blockPopup").classList.remove("hidden");
  if (popupTimer) clearTimeout(popupTimer);
  if (!manual) {
    popupTimer = setTimeout(() => $("blockPopup").classList.add("hidden"), 9000);
  }
}

function dismissPopup() {
  if (popupTimer) clearTimeout(popupTimer);
  $("blockPopup").classList.add("hidden");
}

/* ---------- 左侧四大分类切换 ---------- */
document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.remove("active");
      b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-current", "page");
    $("page-" + btn.dataset.page).classList.add("active");
    $("content").scrollTop = 0;
    if (btn.dataset.page === "threats") refreshThreats();
    if (btn.dataset.page === "scan") loadHistory();
    if (btn.dataset.page === "settings") refreshSettings();
  });
});

/* ---------- 自绘窗口按钮 ---------- */
$("winMin").addEventListener("click", () => invoke("window_minimize"));
$("winMax").addEventListener("click", () => invoke("window_maximize"));
$("winClose").addEventListener("click", () => invoke("window_close"));
$("popupDismiss").addEventListener("click", dismissPopup);
$("blockPopup").addEventListener("click", (e) => {
  if (e.target === $("blockPopup")) dismissPopup();
});

/* ---------- 标题栏拖动与双击最大化（Rust 命令直连，无需 capability 权限） ---------- */
const titlebarEl = document.querySelector(".titlebar");
if (titlebarEl) {
  titlebarEl.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    if (e.target.closest(".window-controls")) return;
    invoke("window_start_drag").catch(() => {});
  });
  titlebarEl.addEventListener("dblclick", (e) => {
    if (e.target.closest(".window-controls")) return;
    invoke("window_maximize").catch(() => {});
  });
}

function syncMaximized() {
  const max = window.innerWidth >= screen.availWidth - 4 && window.innerHeight >= screen.availHeight - 4;
  document.documentElement.classList.toggle("is-maximized", max);
}
window.addEventListener("resize", syncMaximized);
syncMaximized();

/* ---------- 状态与自保护渲染 ---------- */
function setStatus(connected) {
  const dot = $("engineDot");
  const text = $("serviceStatusText");
  const hero = $("heroStatusText");
  const card = $("heroCard");
  const rail = $("railStatusText");
  dot.classList.remove("online", "offline");
  card.classList.toggle("offline", !connected);
  if (connected) {
    dot.classList.add("online");
    text.textContent = "安全防护已启用";
    hero.textContent = "受保护";
    if (rail) rail.textContent = "服务已连接";
  } else {
    dot.classList.add("offline");
    text.textContent = "安全服务未连接";
    hero.textContent = "未受保护";
    if (rail) rail.textContent = "服务未连接";
  }
}

function setSpVal(id, text, cls) {
  const el = $(id);
  if (!el) return;
  el.textContent = text;
  el.className = "sp-val" + (cls ? " " + cls : "");
}

function renderSelfProtect(sp) {
  const badge = $("spBadge");
  const heroBadge = $("heroSpBadge");
  if (!sp) {
    if (badge) { badge.textContent = "未知"; badge.className = "status-pill"; }
    if (heroBadge) heroBadge.textContent = "自保护未知";
    return;
  }
  const dev = sp.mode === "console-dev";
  const procOk = !!sp.process_protected;
  const fileOk = !!sp.file_protected;
  const guardOk = !!sp.guard_running;

  setSpVal("spProcess", procOk ? "已加固" : (dev ? "开发模式跳过" : "未生效"), procOk ? "good" : (dev ? "warn" : "bad"));
  setSpVal("spFile", fileOk ? "已保护" : (dev ? "开发模式跳过" : "未生效"), fileOk ? "good" : (dev ? "warn" : "bad"));
  setSpVal("spGuard", guardOk ? "运行中" : (dev ? "开发模式跳过" : "未运行"), guardOk ? "good" : (dev ? "warn" : "bad"));
  setSpVal("spRegistry", sp.registry_monitor ? "监控中" : "未启用", sp.registry_monitor ? "good" : "bad");
  setSpVal("spDebugger", sp.debugger_monitor ? "监控中" : "未启用", sp.debugger_monitor ? "good" : "bad");
  setSpVal("spMode", dev ? "控制台开发模式" : "Windows 服务（SYSTEM）", dev ? "warn" : "good");
  const age = Number(sp.guard_heartbeat_age_sec);
  if (dev) {
    setSpVal("spHeartbeat", "开发模式跳过", "warn");
  } else if (!guardOk || age < 0) {
    setSpVal("spHeartbeat", age < 0 ? "无心跳记录" : age + " 秒前（已超时）", "bad");
  } else {
    setSpVal("spHeartbeat", age + " 秒前", age <= 10 ? "good" : "bad");
  }
  const procEl = $("spProcess");
  if (procEl) procEl.title = "进程 DACL：仅 SYSTEM 可终止/写入，管理员与普通用户仅可查询";
  const fileEl = $("spFile");
  if (fileEl) fileEl.title = "安装目录 / 隔离区 / 备份目录 ACL 收紧，管理员只读";
  const regEl = $("spRegistry");
  if (regEl) regEl.title = "监控自身服务键、Winlogon、IFEO、Run/RunOnce 与启动目录";
  const dbgEl = $("spDebugger");
  if (dbgEl) dbgEl.title = "周期性检查调试端口/调试对象句柄与异常模块加载";
  setSpVal("spTamper", String(sp.tamper_events ?? 0), Number(sp.tamper_events) > 0 ? "warn" : "");
  setSpVal("spRegEvents", String(sp.registry_events ?? 0), Number(sp.registry_events) > 0 ? "warn" : "");
  const last = $("spLastEvent");
  if (last) last.textContent = sp.last_event ? "最近处置：" + sp.last_event : "暂无自保护处置事件";
  lastSpEventText = sp.last_event ? String(sp.last_event) : "";
  renderSelfProtectTimeline();

  const strict = !!sp.strict;
  if (badge) {
    if (!sp.enabled) {
      badge.textContent = "未启用";
      badge.className = "status-pill bad";
    } else if (strict && procOk && fileOk && guardOk) {
      badge.textContent = "严格模式 · 全部生效";
      badge.className = "status-pill good";
    } else if (strict) {
      badge.textContent = "严格模式 · 部分生效";
      badge.className = "status-pill warn";
    } else {
      badge.textContent = "基础模式";
      badge.className = "status-pill warn";
    }
  }
  if (heroBadge) {
    if (dev) {
      heroBadge.textContent = "自保护 · 控制台开发模式";
    } else {
      heroBadge.textContent = sp.enabled
        ? "严格自保护 · 守护" + (guardOk ? "在线" : "离线")
        : "自保护未启用";
    }
  }
}

function eventMatchesFilter(e) {
  if (eventFilter === "all") return true;
  const t = String((e && e.type) || "");
  if (eventFilter === "threat") return t === "threat" || t === "sandbox" || t === "quarantine";
  if (eventFilter === "selfprotect") return t === "selfprotect";
  if (eventFilter === "scan") return t === "scan" || t === "process" || t === "service";
  return true;
}

function renderSelfProtectTimeline() {
  const el = $("spTimeline");
  if (!el) return;
  const levelMap = { high: "error", critical: "error", medium: "warn", low: "info", error: "error", warn: "warn", info: "info" };
  const spEvents = events.filter((e) => e && e.type === "selfprotect").slice(0, 8);
  if (!spEvents.length) {
    if (lastSpEventText) {
      el.innerHTML = `<div class="timeline-item warn">
        <span class="timeline-dot warn"></span>
        <div class="timeline-body">
          <div class="timeline-msg">${esc(lastSpEventText)}</div>
          <div class="timeline-time">服务启动后最近一次自保护处置</div>
        </div>
      </div>`;
    } else {
      el.innerHTML = '<div class="empty">暂无自保护事件</div>';
    }
    return;
  }
  el.innerHTML = spEvents.map((e) => {
    const cls = levelMap[e.level] || "info";
    const time = (e.timestamp || "").slice(11, 19) || (e.timestamp || "").slice(0, 19);
    return `<div class="timeline-item ${cls}">
      <span class="timeline-dot ${cls}"></span>
      <div class="timeline-body">
        <div class="timeline-msg">${esc(e.message)}${e.path ? " · " + esc(e.path) : ""}</div>
        <div class="timeline-time">${esc(time)}</div>
      </div>
    </div>`;
  }).join("");
}

function renderEvents() {
  const list = $("eventList");
  const shown = events.filter(eventMatchesFilter);
  if (!shown.length) {
    list.innerHTML = '<div class="empty">' + (events.length ? "当前筛选条件下暂无事件" : "暂无事件记录") + "</div>";
  } else {
    const levelMap = { high: "error", medium: "warn", low: "info", critical: "error", warn: "warn", error: "error", info: "info" };
    const typeMap = { threat: "威胁", selfprotect: "自保护", service: "服务", scan: "扫描", webfilter: "网页过滤", process: "进程", quarantine: "隔离", sandbox: "沙箱" };
    list.innerHTML = shown.slice(0, 80).map((e) => {
      const cls = levelMap[e.level] || "info";
      const time = (e.timestamp || "").slice(11, 19) || (e.timestamp || "").slice(0, 19);
      const typeLabel = typeMap[e.type] || e.type || "事件";
      return `<div class="event-row ${cls}">
        <span class="event-time">${esc(time)}</span>
        <span class="event-type">${esc(typeLabel)}</span>
        <span class="event-msg">${esc(e.message)}${e.path ? " · " + esc(e.path) : ""}</span>
      </div>`;
    }).join("");
  }
  $("eventCountChip").textContent = events.length + " 条";
  renderSelfProtectTimeline();
}

function pushEvent(record) {
  if (!record || !record.message) return;
  events.unshift(record);
  if (events.length > 200) events.pop();
  renderEvents();
  const type = String(record.type || "");
  if (type === "threat" || type.includes("threat")) {
    showPopup("检测到威胁（只读扫描上报，未隔离）", record.message,
      [record.threat, record.path, record.timestamp].filter(Boolean).join(" · "));
  }
  if (type === "selfprotect") {
    if (selfProtectRefreshTimer) clearTimeout(selfProtectRefreshTimer);
    selfProtectRefreshTimer = setTimeout(() => { refreshThreats(); }, 600);
  }
}

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  let x = v;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return x.toFixed(i ? 1 : 0) + " " + units[i];
}

function renderQuarantineDetail(item) {
  const panel = $("qDetail");
  if (!panel) return;
  if (!item) { panel.classList.add("hidden"); return; }
  const rows = [
    ["威胁名称", item.threat_name || "--"],
    ["威胁等级", item.threat_level || "--"],
    ["原始路径", item.original_path || "--"],
    ["隔离时间", item.quarantine_date || "--"],
    ["文件大小", fmtBytes(item.file_size)],
    ["SHA-256", item.sha256 || "--"],
    ["隔离编号", item.id || "--"],
  ];
  $("qDetailBody").innerHTML = rows.map(([k, v]) =>
    `<div class="q-detail-item"><span class="sp-key">${esc(k)}</span><span class="q-detail-val" title="${esc(v)}">${esc(v)}</span></div>`
  ).join("");
  panel.classList.remove("hidden");
}

function renderQuarantine(items) {
  const body = $("quarantineBody");
  quarantineItems = items || [];
  $("quarantineCountChip").textContent = quarantineItems.length + " 项";
  if (!quarantineItems.length) {
    body.innerHTML = '<tr><td colspan="3" class="empty">隔离区为空</td></tr>';
    renderQuarantineDetail(null);
    return;
  }
  body.innerHTML = quarantineItems.map((it) => `<tr>
    <td>${esc(it.threat_name || "未命名威胁")}</td>
    <td>${esc(it.original_path || "")}</td>
    <td><div class="actions">
      <button class="btn btn-standard btn-sm" data-q="detail" data-id="${esc(it.id)}">详情</button>
      <button class="btn btn-standard btn-sm" data-q="restore" data-id="${esc(it.id)}">恢复</button>
      <button class="btn btn-standard btn-sm" data-q="delete" data-id="${esc(it.id)}">删除</button>
      <button class="btn btn-danger btn-sm" data-q="destroy" data-id="${esc(it.id)}">销毁</button>
    </div></td>
  </tr>`).join("");
  body.querySelectorAll("button[data-q]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.q;
      if (action === "detail") {
        try {
          const r = await call("quarantine_get", { id: btn.dataset.id });
          renderQuarantineDetail(r.item || quarantineItems.find((x) => x.id === btn.dataset.id));
        } catch (e) { toast(e.message, true); }
        return;
      }
      const cmd = action === "restore" ? "quarantine_restore" :
                  action === "delete" ? "quarantine_delete" : "quarantine_destroy";
      try {
        const r = await call(cmd, { id: btn.dataset.id });
        toast((r.ok ? "操作成功：" : "操作失败：") + action);
        refreshThreats();
      } catch (e) { toast(e.message, true); }
    });
  });
}

async function refreshThreats() {
  try {
    const st = await call("status");
    setStatus(true);
    $("metricScanned").textContent = st.scanned ?? 0;
    $("metricQuarantine").textContent = st.quarantine_count ?? 0;
    $("metricBehavior").textContent = st.behavior_hits ?? 0;
    $("metricRules").textContent = st.yara_rules ?? 0;
    $("badgeRules").textContent = st.yara_rules ?? 0;
    $("tileProtection").textContent = st.protection ? "已开启" : "已关闭";
    $("tileProtection").className = "stat-value " + (st.protection ? "good" : "bad");
    const wf = st.webfilter || {};
    $("tileWebfilter").textContent = wf.enabled ? "运行中" : "已关闭";
    $("tileWebfilter").className = "stat-value " + (wf.enabled ? "good" : "bad");
    $("tileMl").textContent = st.ml_available ? "ONNX 已加载" : "YARA 降级";
    $("tileMlDetail").textContent = st.ml_status || "YARA-only";
    $("engineText").textContent = st.ml_available ? "YARA + ONNX 行为评分" : "YARA + 银狐启发（ML 降级）";
    renderSelfProtect(st.selfprotect);
    currentBuild = st.build_version || currentBuild;
    $("buildLabel").textContent = currentBuild;
    $("buildStatusText").textContent = "build " + currentBuild;
    $("aboutBuild").textContent = currentBuild;
    $("updateBuildChip").textContent = "当前 build " + currentBuild;
    $("swProtection").checked = !!st.protection;
    $("swSandbox").checked = !!st.sandbox;
    $("swAutoQuarantine").checked = !!st.auto_quarantine;
    $("swWebfilter").checked = !!wf.enabled;
    webfilterRules = wf.rules || [];
    renderRules();
    const q = await call("quarantine_list");
    renderQuarantine(q.items || []);
  } catch (e) {
    setStatus(false);
    renderSelfProtect(null);
    toast(e.message, true);
  }
}

async function refreshSettings() {
  try {
    const wf = await call("webfilter_status");
    const data = wf.webfilter || {};
    $("swWebfilter").checked = !!data.enabled;
    webfilterRules = data.rules || [];
    renderRules();
    await loadHeuristicConfig();
    await loadSchedule();
  } catch (e) { toast(e.message, true); }
}

function renderRules() {
  $("ruleCountChip").textContent = webfilterRules.length + " 条";
  const el = $("ruleList");
  if (!webfilterRules.length) {
    el.innerHTML = '<div class="empty">暂无自定义规则</div>';
    return;
  }
  el.innerHTML = webfilterRules.map((r, i) => `<div class="rule-row">
    <div><span class="rule-tag">${esc(r.kind || "domain")}</span>${esc(r.value || "")}</div>
    <button class="btn btn-danger btn-sm" data-rule="${i}">删除</button>
  </div>`).join("");
  el.querySelectorAll("button[data-rule]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const r = webfilterRules[Number(btn.dataset.rule)];
      if (!r) return;
      try {
        await call("webfilter_remove_rule", { kind: r.kind, value: r.value });
        toast("规则已删除");
        refreshSettings();
      } catch (e) { toast(e.message, true); }
    });
  });
}

/* ---------- 防护开关 ---------- */
const switches = [
  ["swProtection", "set_protection"],
  ["swSandbox", "set_sandbox"],
  ["swAutoQuarantine", "set_auto_quarantine"],
  ["swWebfilter", "webfilter_set"],
];
switches.forEach(([id, cmd]) => {
  $(id).addEventListener("change", async (e) => {
    try {
      await call(cmd, { enabled: e.target.checked });
      toast("设置已保存");
      refreshThreats();
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(err.message, true);
    }
  });
});

/* ---------- 定时与自动扫描 ---------- */
const SCHED_DAYS_ZH = { daily: "每天", weekdays: "工作日", sun: "每周日", mon: "每周一",
  tue: "每周二", wed: "每周三", thu: "每周四", fri: "每周五", sat: "每周六" };

async function loadSchedule() {
  try {
    const r = await call("schedule_get");
    const cfg = r.config || {};
    const st = r.status || {};
    $("swSchedule").checked = !!cfg.enabled;
    $("swRemovable").checked = cfg.auto_scan_removable !== false;
    if (cfg.time_of_day) $("schedTime").value = cfg.time_of_day;
    if (cfg.days && SCHED_DAYS_ZH[cfg.days]) $("schedDays").value = cfg.days;
    $("schedChip").textContent = cfg.enabled
      ? ((cfg.time_of_day || "12:00") + " · " + (SCHED_DAYS_ZH[cfg.days] || "每天"))
      : "未启用";
    const parts = [];
    if (st.last_run_summary) parts.push("最近扫描：" + st.last_run_summary);
    if (st.last_run_date) parts.push("计划执行日：" + st.last_run_date);
    if (st.last_removable) parts.push("最近 U 盘：" + st.last_removable);
    $("schedLastRun").textContent = parts.length ? parts.join("；") : "尚未执行定时扫描";
  } catch (_) {}
}

$("btnSaveSchedule").addEventListener("click", async () => {
  try {
    await call("set_schedule", { config: {
      enabled: $("swSchedule").checked,
      auto_scan_removable: $("swRemovable").checked,
      time_of_day: $("schedTime").value || "12:00",
      days: $("schedDays").value,
    }});
    toast("扫描计划已保存");
    loadSchedule();
  } catch (e) { toast(e.message, true); }
});

/* ---------- 扫描结果渲染 ---------- */
function renderSignalBars(signals, score, verdict) {
  const wrap = $("signalBars");
  if (!wrap) return;
  const sigs = Array.isArray(signals) ? signals.slice() : [];
  if (!sigs.length) {
    wrap.classList.add("hidden");
    wrap.innerHTML = "";
    return;
  }
  sigs.sort((a, b) => Math.abs(Number(b.weight) || 0) - Math.abs(Number(a.weight) || 0));
  const max = Math.max(10, ...sigs.map((s) => Math.abs(Number(s.weight) || 0)));
  const head = `<div class="signal-head"><span>启发信号权重</span><span class="signal-total">总分 ${esc(score)} · ${esc(verdict)}</span></div>`;
  wrap.innerHTML = head + sigs.map((s) => {
    const w = Number(s.weight) || 0;
    const pct = Math.max(4, Math.round((Math.abs(w) / max) * 100));
    const cls = w < 0 ? "good" : (w >= 25 ? "bad" : (w >= 12 ? "warn" : "info"));
    const label = esc(s.desc || s.id || "");
    return `<div class="signal-row" title="${esc(s.id || "")}">
      <span class="signal-desc">${label}</span>
      <span class="signal-track"><span class="signal-fill ${cls}" style="width:${pct}%"></span></span>
      <span class="signal-weight ${cls}">${w > 0 ? "+" : ""}${esc(w)}</span>
    </div>`;
  }).join("");
  wrap.classList.remove("hidden");
}

function renderScanResult(r) {
  const res = r && r.result;
  const summary = $("scanSummary");
  const chip = $("scanVerdictChip");
  if (!res) {
    summary.classList.add("hidden");
    renderSignalBars([], 0, "");
    const st = r && r.stats;
    if (st) {
      const threats = Number(st.malicious || 0) + Number(st.suspicious || 0);
      chip.textContent = threats > 0 ? "目录扫描 · 发现威胁" : "目录扫描完成";
      chip.className = "status-pill " + (threats > 0 ? "warn" : "good");
    } else {
      chip.textContent = "目录扫描完成";
      chip.className = "chip";
    }
    return;
  }
  const verdict = res.verdict || "unknown";
  const cls = verdict === "malicious" ? "bad" : (verdict === "suspicious" ? "warn" : (verdict === "clean" ? "good" : ""));
  summary.classList.remove("hidden");
  chip.textContent = verdict === "malicious" ? "恶意" : verdict === "suspicious" ? "可疑" : verdict === "clean" ? "安全" : verdict;
  chip.className = "status-pill " + (cls || "");
  $("sumVerdict").textContent = verdict;
  $("sumVerdict").className = "sp-val " + cls;
  $("sumThreat").textContent = res.threat || "无";
  $("sumEngine").textContent = (res.engine || "--") + (res.cached ? " · 缓存命中" : "");
  const hs = res.heuristic_score ?? 0;
  $("sumScore").textContent = hs + (res.heuristic_verdict ? "（" + res.heuristic_verdict + "）" : "");
  $("sumScore").className = "sp-val " + (hs >= 60 ? "bad" : (hs >= 35 ? "warn" : ""));
  const sigs = Array.isArray(res.heuristic_signals) ? res.heuristic_signals : [];
  const sigText = sigs.length
    ? sigs.map((s) => (s.desc || s.id) + "(" + s.weight + ")").join("；")
    : (res.heuristic_summary || "未命中启发信号");
  $("sumSignals").textContent = sigText;
  $("sumSignals").className = "sp-val";
  $("sumSignals").title = sigText;
  renderSignalBars(sigs, hs, res.heuristic_verdict || verdict);
}

/* ---------- 扫描历史 ---------- */
function renderHistory(items) {
  const el = $("historyList");
  if (!el) return;
  scanHistory = Array.isArray(items) ? items : [];
  $("historyCountChip").textContent = scanHistory.length + " 条";
  if (!scanHistory.length) {
    el.innerHTML = '<div class="empty">暂无扫描记录</div>';
    return;
  }
  el.innerHTML = scanHistory.slice(0, 80).map((h) => {
    const v = h.verdict || "clean";
    const cls = v === "malicious" ? "bad" : (v === "suspicious" ? "warn" : (v === "clean" ? "good" : ""));
    const label = v === "malicious" ? "恶意" : v === "suspicious" ? "可疑" : v === "clean" ? "安全" : v;
    const time = (h.timestamp || "").slice(11, 19) || (h.timestamp || "").slice(0, 19);
    const meta = [
      h.threat || "无威胁",
      "启发 " + (h.heuristic_score ?? 0),
      h.engine || "--",
      h.cached ? "缓存" : null,
      h.duration_ms != null ? h.duration_ms + " ms" : null,
    ].filter(Boolean).join(" · ");
    return `<div class="history-row">
      <span class="history-time">${esc(time)}</span>
      <span class="status-pill ${cls}">${esc(label)}</span>
      <div class="history-main">
        <div class="history-path" title="${esc(h.path || "")}">${esc(h.path || "")}</div>
        <div class="history-meta">${esc(meta)}</div>
      </div>
      <button class="btn btn-standard btn-sm" data-hist-path="${esc(h.path || "")}">填入路径</button>
    </div>`;
  }).join("");
  el.querySelectorAll("button[data-hist-path]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = btn.dataset.histPath || "";
      if (!p) return;
      $("scanPath").value = p;
      toast("已填入扫描路径");
    });
  });
}

async function loadHistory() {
  try {
    const r = await call("scan_history");
    renderHistory(r.items || []);
  } catch (_) {}
}

/* ---------- 银狐启发阈值配置 ---------- */
const HC_FIELDS = [
  ["pe", "hcPeMal", "hcPeSus", "pe_malicious", "pe_suspicious"],
  ["script", "hcScriptMal", "hcScriptSus", "script_malicious", "script_suspicious"],
  ["lnk", "hcLnkMal", "hcLnkSus", "lnk_malicious", "lnk_suspicious"],
  ["office", "hcOfficeMal", "hcOfficeSus", "office_malicious", "office_suspicious"],
  ["archive", "hcArchiveMal", "hcArchiveSus", "archive_malicious", "archive_suspicious"],
  ["behavior", "hcBehaviorMal", "hcBehaviorSus", "behavior_malicious", "behavior_suspicious"],
];

function syncHeuristicSlider(id) {
  const el = $(id);
  const val = $(id + "Val");
  if (el && val) val.textContent = el.value;
}

function bindHeuristicSliders() {
  HC_FIELDS.forEach(([, malId, susId]) => {
    const mal = $(malId);
    const sus = $(susId);
    if (!mal || !sus) return;
    const clampPair = (changed) => {
      let m = Number(mal.value);
      let s = Number(sus.value);
      if (changed === "sus" && s >= m) {
        s = Math.max(10, m - 1);
        sus.value = String(s);
      }
      if (changed === "mal" && s >= m) {
        s = Math.max(10, m - 1);
        sus.value = String(s);
      }
      syncHeuristicSlider(malId);
      syncHeuristicSlider(susId);
    };
    mal.addEventListener("input", () => clampPair("mal"));
    sus.addEventListener("input", () => clampPair("sus"));
  });
}

function applyHeuristicConfig(cfg) {
  if (!cfg) return;
  HC_FIELDS.forEach(([, malId, susId, malKey, susKey]) => {
    const mal = $(malId);
    const sus = $(susId);
    if (!mal || !sus) return;
    if (cfg[malKey] != null) mal.value = String(cfg[malKey]);
    if (cfg[susKey] != null) sus.value = String(cfg[susKey]);
    syncHeuristicSlider(malId);
    syncHeuristicSlider(susId);
  });
  const chip = $("heuristicChip");
  if (chip) {
    const isDefault = heuristicDefaults && HC_FIELDS.every(([, , , mk, sk]) =>
      Number(cfg[mk]) === Number(heuristicDefaults[mk]) && Number(cfg[sk]) === Number(heuristicDefaults[sk]));
    chip.textContent = isDefault ? "默认阈值" : "已自定义";
  }
}

async function loadHeuristicConfig() {
  try {
    const r = await call("heuristic_config");
    heuristicConfig = r.config || null;
    heuristicDefaults = r.defaults || null;
    applyHeuristicConfig(heuristicConfig);
  } catch (_) {}
}

async function saveHeuristicConfig(reset) {
  try {
    let args;
    if (reset) {
      args = { reset: true };
    } else {
      const payload = {};
      let invalid = false;
      HC_FIELDS.forEach(([, malId, susId, malKey, susKey]) => {
        const m = Number($(malId).value);
        const s = Number($(susId).value);
        payload[malKey] = m;
        payload[susKey] = s;
        if (s >= m) invalid = true;
      });
      if (invalid) { toast("可疑阈值必须低于恶意阈值", true); return; }
      args = { config: payload };
    }
    const r = await call("set_heuristic_config", args);
    heuristicConfig = r.config || heuristicConfig;
    heuristicDefaults = r.defaults || heuristicDefaults;
    applyHeuristicConfig(heuristicConfig);
    toast(reset ? "已恢复默认阈值" : "启发阈值已保存并生效");
  } catch (e) { toast(e.message, true); }
}

/* ---------- 扫描 ---------- */
$("btnStartScan").addEventListener("click", async () => {
  const path = $("scanPath").value.trim();
  if (!path) { toast("请输入扫描路径", true); return; }
  const btn = $("btnStartScan");
  const radar = $("radarImg");
  btn.disabled = true;
  radar.classList.add("spinning");
  $("scanSummary").classList.add("hidden");
  $("scanVerdictChip").textContent = "扫描中";
  $("scanVerdictChip").className = "chip";
  $("scanResult").textContent = "正在扫描 " + path + " …";
  try {
    const r = await call("scan_path", { path });
    $("scanResult").textContent = JSON.stringify(r, null, 2);
    renderScanResult(r);
    toast("扫描完成");
    loadHistory();
    refreshThreats();
  } catch (e) {
    $("scanResult").textContent = "扫描失败：" + e.message;
    toast(e.message, true);
  } finally {
    btn.disabled = false;
    radar.classList.remove("spinning");
  }
});

/* ---------- 沙箱提交 ---------- */
$("btnSandboxSubmit").addEventListener("click", async () => {
  const path = $("sandboxPath").value.trim();
  if (!path) { toast("请输入样本路径", true); return; }
  $("sandboxReport").textContent = "正在沙箱观察 " + path + " …";
  try {
    const r = await call("sandbox_submit", { path });
    $("sandboxReport").textContent = JSON.stringify(r.report || r, null, 2);
    toast("沙箱观察完成");
  } catch (e) {
    $("sandboxReport").textContent = "沙箱失败：" + e.message;
    toast(e.message, true);
  }
});

/* ---------- 网页过滤规则 ---------- */
$("btnAddRule").addEventListener("click", async () => {
  const kind = $("ruleKind").value;
  const value = $("ruleValue").value.trim();
  if (!value) { toast("请输入规则值", true); return; }
  try {
    await call("webfilter_add_rule", { kind, value });
    $("ruleValue").value = "";
    toast("规则已添加");
    refreshSettings();
  } catch (e) { toast(e.message, true); }
});

/* ---------- 在线更新 ---------- */
async function checkUpdate() {
  try {
    const r = await call("check_update");
    const info = r.update || {};
    $("remoteBuild").textContent = info.build_version || "未获取";
    $("remoteUrl").textContent = info.setup_download_url || "未获取";
    $("updateHint").textContent = info.error
      ? "检查失败：" + info.error
      : (info.newer ? "发现新版本 build " + info.build_version : "当前已是最新构建");
    const hasDl = !!info.has_download && info.setup_download_url !== "null";
    $("btnDownloadUpdate").classList.toggle("hidden", !hasDl);
    if (hasDl) $("btnDownloadUpdate").dataset.url = info.setup_download_url;
    toast(info.error ? "更新检查失败：" + info.error : "版本检查完成");
  } catch (e) { toast(e.message, true); }
}
$("btnCheckUpdate").addEventListener("click", checkUpdate);
$("btnTopUpdate").addEventListener("click", () => {
  document.querySelector('.nav-item[data-page="settings"]').click();
  checkUpdate();
});
$("btnDownloadUpdate").addEventListener("click", async () => {
  const url = $("btnDownloadUpdate").dataset.url;
  if (!url || url === "null") return;
  try {
    const r = await call("download_update", { url });
    toast(r.ok ? "安装包已下载至 " + r.path : "下载失败", !r.ok);
  } catch (e) { toast(e.message, true); }
});

/* ---------- 交流入口 ---------- */
function openChat() {
  showPopup(
    "加入群星终端安全交流",
    "项目仓库：https://github.com/HaoKernel/StarlingsEndpointSecurity\n版本清单：version.json 中的 buildversion 与 setupdownloadurl",
    "欢迎提交 issue、规则样本与改进建议",
    true
  );
}
$("btnTopChat").addEventListener("click", openChat);
$("btnAboutChat").addEventListener("click", openChat);

$("btnRefreshThreats").addEventListener("click", refreshThreats);
$("btnQuickScan").addEventListener("click", () => {
  document.querySelector('.nav-item[data-page="scan"]').click();
  $("scanPath").focus();
});

/* ---------- 增强交互：事件筛选 / 隔离详情 / 扫描历史 / 启发阈值 / 日志导出 ---------- */
document.querySelectorAll("#eventFilters .filter-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    eventFilter = btn.dataset.filter || "all";
    document.querySelectorAll("#eventFilters .filter-chip").forEach((b) => b.classList.toggle("active", b === btn));
    renderEvents();
  });
});

const qDetailClose = $("qDetailClose");
if (qDetailClose) qDetailClose.addEventListener("click", () => renderQuarantineDetail(null));

const btnClearHistory = $("btnClearHistory");
if (btnClearHistory) {
  btnClearHistory.addEventListener("click", async () => {
    try {
      await call("scan_history_clear");
      renderHistory([]);
      toast("扫描历史已清空");
    } catch (e) { toast(e.message, true); }
  });
}

const btnSaveHeuristic = $("btnSaveHeuristic");
if (btnSaveHeuristic) btnSaveHeuristic.addEventListener("click", () => saveHeuristicConfig(false));
const btnResetHeuristic = $("btnResetHeuristic");
if (btnResetHeuristic) btnResetHeuristic.addEventListener("click", () => saveHeuristicConfig(true));
bindHeuristicSliders();

const btnExportLogs = $("btnExportLogs");
if (btnExportLogs) {
  btnExportLogs.addEventListener("click", async () => {
    try {
      const r = await call("export_logs");
      if (r.ok) {
        $("exportLogsHint").textContent = "已导出 " + (r.files ?? 0) + " 个日志文件至 " + (r.path || "");
        toast("日志已导出");
      } else {
        $("exportLogsHint").textContent = "日志导出失败";
        toast("日志导出失败", true);
      }
    } catch (e) { toast(e.message, true); }
  });
}

async function init() {
  applyTheme(themePref());
  try {
    const v = await invoke("get_build_version");
    if (v) {
      currentBuild = v;
      $("buildLabel").textContent = v;
      $("buildStatusText").textContent = "build " + v;
      $("aboutBuild").textContent = v;
      $("updateBuildChip").textContent = "当前 build " + v;
    }
  } catch (_) {}
  const connected = await invoke("service_connected");
  setStatus(connected);
  if (connected) {
    await refreshThreats();
    await loadHistory();
    await loadHeuristicConfig();
    await loadSchedule();
  }

  // 右键扫描：资源管理器以 --scan <path> 启动时自动切换到扫描页并执行。
  try {
    const initial = await invoke("get_initial_scan");
    if (initial) {
      document.querySelector('.nav-item[data-page="scan"]').click();
      $("scanPath").value = initial;
      $("btnStartScan").click();
    }
  } catch (_) {}

  await listen("av-event", (e) => pushEvent(e.payload));
  await listen("service-connected", (e) => {
    setStatus(!!(e.payload && e.payload.connected));
    if (e.payload && e.payload.connected) refreshThreats();
  });
  await listen("service-disconnected", () => {
    setStatus(false);
    toast("与服务连接中断，正在等待重连", true);
  });
  setInterval(async () => {
    const ok = await invoke("service_connected");
    if (ok) {
      setStatus(true);
      if (document.querySelector('.nav-item[data-page="threats"]').classList.contains("active")) {
        await refreshThreats();
      }
    } else {
      setStatus(false);
      await invoke("service_reconnect");
    }
  }, 8000);
}

init();
