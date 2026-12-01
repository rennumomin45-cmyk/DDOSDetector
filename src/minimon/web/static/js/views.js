import { renderTimeSeriesChart } from "./charts.js";
import { getActiveAttackIps, getAttackLifecycleRows, state } from "./state.js";

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(Number(ts) * 1000).toLocaleString();
}

function fmtAttackType(raw) {
  return String(raw || "unknown")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function kpiCard(label, value, tone = "", meta = "") {
  const card = el("div", "kpi-card");
  card.append(el("div", "kpi-label", label));
  card.append(el("div", `kpi-value ${tone}`, String(value)));
  if (meta) card.append(el("div", "kpi-meta", meta));
  return card;
}

export function renderOverview(root, onNavigate) {
  const totalPps = state.hosts.reduce((s, h) => s + (Number(h.packets_per_second) || 0), 0);
  const totalMbps = state.hosts.reduce((s, h) => s + (Number(h.megabits_per_second) || 0), 0);
  const totalPacketsCaptured = totalPps;
  const totalAttacks = state.events.filter((e) => e.kind === "attack").length;
  const activeCount = getActiveAttackIps().size;

  const kpis = el("div", "kpi-grid");
  kpis.append(
    kpiCard("Packets Per Second", totalPps.toFixed(1), "cyan", "Ingress traffic rate"),
    kpiCard("Bytes Per Second", `${totalMbps.toFixed(3)} Mbps`, "blue", "Bandwidth throughput"),
    kpiCard("Total Packets Captured", totalPacketsCaptured.toLocaleString(), "", "Session packet count"),
    kpiCard("Detected Attacks", totalAttacks, totalAttacks > 0 ? "red" : "", "Active threat events")
  );
  root.append(kpis);

  const header = el("div", "overview-header");
  header.append(
    el("h2", "", "Live Network Traffic"),
    el("button", "btn", "Fullscreen")
  );
  const subtitle = el("div", "overview-subtitle", "Real-time packets-per-second and bandwidth streamed from backend SSE");
  root.append(header, subtitle);

  const chartCard = el("div", "card");
  const chartHead = el("div", "card-header");
  chartHead.append(el("h3", "card-title", "Live Network Traffic"));
  const latestPps = state.history.length
    ? Number(state.history[state.history.length - 1].totalPps).toFixed(1)
    : "0";
  chartHead.append(el("span", "badge info", `${latestPps} pps`));
  chartCard.append(chartHead);

  const chartBody = el("div", "card-body");
  const box = el("div", "chart-box");
  const filtered = state.history.slice(-120);
  renderTimeSeriesChart(box, filtered, {
    valueKey: "totalPps",
    label: "Packets Per Second",
    unit: "pps",
    color: "#22d3ee",
    decimals: 1,
  });
  chartBody.append(box);
  chartCard.append(chartBody);

  // Protocol Distribution Donut (right column of row 1)
  const protoCard = el("div", "card");
  const protoHead = el("div", "card-header");
  protoHead.append(el("h3", "card-title", "Protocol Distribution"));
  protoCard.append(protoHead);
  const protoBody = el("div", "card-body");
  const protoBox = el("div", "chart-box");
  protoBox.style.height = "300px";
  const protoTotals = {};
  for (const h of state.hosts) {
    for (const [proto, count] of Object.entries(h.protocol_counts || {})) {
      protoTotals[proto] = (protoTotals[proto] || 0) + (Number(count) || 0);
    }
  }
  const protoColors = {
    TCP: "#22d3ee",
    UDP: "#5794ff",
    ICMP: "#ffbf5b",
    HTTP: "#27d69a",
    HTTPS: "#27d69a",
  };
  const protoEntries = Object.entries(protoTotals)
    .map(([label, value]) => ({ label, value, color: protoColors[label] || "#8499b5" }))
    .sort((a, b) => b.value - a.value);
  renderDonutChart(protoBox, protoEntries);
  protoBody.append(protoBox);
  protoCard.append(protoBody);

  // First content row: chart (left, larger) + protocol donut (right)
  const row1 = el("div", "section-grid");
  row1.append(chartCard, protoCard);
  root.append(row1);

  // Attack Detection History Table (left column of row 2)
  const histCard = el("div", "card");
  const histHead = el("div", "card-header");
  histHead.append(el("h3", "card-title", "Attack Detection History"));
  const histBtn = el("button", "btn", "View History");
  histBtn.onclick = () => onNavigate("history");
  histHead.append(histBtn);
  histCard.append(histHead);

  const histBody = el("div", "card-body");
  const episodes = getAttackLifecycleRows();
  if (!episodes.length) {
    histBody.append(el("div", "empty-state", "No attack or recovery events detected yet."));
  } else {
    const wrap = el("div", "table-wrap");
    const table = el("table");
    table.innerHTML = "<thead><tr><th>Timestamp</th><th>Attack Type</th><th>Source IP</th><th>Severity</th><th>Status</th></tr></thead>";
    const tbody = el("tbody");
    for (const ep of episodes.slice(0, 8)) {
      const tr = el("tr");
      const sevClass = ep.severity === "High" ? "high" : ep.severity === "Medium" ? "medium" : "normal";
      const statusClass = ep.status === "ACTIVE" ? "attack" : "recovery";
      tr.append(
        el("td", "mono", fmtTime(ep.detectedAt)),
        el("td", "", fmtAttackType(ep.attackType)),
        el("td", "mono", ep.ip),
        el("td", "", el("span", `badge ${sevClass}`, ep.severity)),
        el("td", "", el("span", `badge ${statusClass}`, ep.status))
      );
      tbody.append(tr);
    }
    table.append(tbody);
    wrap.append(table);
    histBody.append(wrap);
  }
  histCard.append(histBody);

  // Recent Alerts panel (right column of row 2)
  const alertCard = el("div", "card");
  const alertHead = el("div", "card-header");
  alertHead.append(el("h3", "card-title", "Recent Alerts"));
  alertCard.append(alertHead);

  const alertBody = el("div", "card-body");
  if (!episodes.length) {
    alertBody.append(el("div", "empty-state", "No recent alerts."));
  } else {
    for (const ep of episodes.slice(0, 5)) {
      const item = el("div", "alert-item");
      const isCritical = ep.severity === "High";
      const isWarning = ep.severity === "Medium";
      item.classList.add(isCritical ? "critical" : isWarning ? "warning" : "info");
      const icon = isCritical ? "!" : isWarning ? "⚠" : "i";
      item.append(el("div", "alert-icon", icon));
      const content = el("div", "alert-content");
      const title = el("div", "alert-title", `${fmtAttackType(ep.attackType)} from ${ep.ip}`);
      const meta = el("div", "alert-meta");
      meta.append(
        el("span", "", ep.severity),
        el("span", "", ep.status),
        el("span", "", `${ep.pps.toFixed(0)} pps`)
      );
      content.append(title, meta);
      item.append(content);
      alertBody.append(item);
    }
  }
  alertCard.append(alertBody);

  // Second content row: attack history (left) + recent alerts (right)
  const row2 = el("div", "section-grid");
  row2.append(histCard, alertCard);
  root.append(row2);
}

export function renderLiveMonitoring(root, onTimeWindowChange) {
  const toolbarCard = el("div", "card");
  const head = el("div", "card-header");
  head.append(el("h3", "card-title", "Live Telemetry Window"));

  const grp = el("div", "btn-group");
  for (const [label, secs] of [
    ["Last 1m", 60],
    ["Last 5m", 300],
    ["Last 15m", 900],
    ["Last 1h", 3600],
  ]) {
    const btn = el("button", `btn-seg ${state.timeWindowSeconds === secs ? "active" : ""}`, label);
    btn.onclick = () => onTimeWindowChange(secs);
    grp.append(btn);
  }
  head.append(grp);
  toolbarCard.append(head);
  root.append(toolbarCard);

  const latestTs = state.history.length
    ? state.history[state.history.length - 1].timestamp
    : Date.now() / 1000;
  const cutoff = latestTs - state.timeWindowSeconds;
  const filtered = state.history.filter((p) => p.timestamp >= cutoff);

  const grid = el("div", "grid-2");
  const chartDefs = [
    { key: "totalPps", title: "Packets Per Second", unit: "pps", color: "#22d3ee", decimals: 1 },
    { key: "totalMbps", title: "Network Bandwidth", unit: "Mbps", color: "#3b82f6", decimals: 3 },
    { key: "totalSyns", title: "SYN Packets", unit: "SYNs", color: "#f43f5e", decimals: 0 },
    { key: "totalFlows", title: "Flow Rate", unit: "flows/s", color: "#10b981", decimals: 1 },
  ];

  for (const def of chartDefs) {
    const card = el("div", "card");
    const cHead = el("div", "card-header");
    cHead.append(el("h3", "card-title", def.title));
    const latestVal = filtered.length ? Number(filtered[filtered.length - 1][def.key]).toFixed(def.decimals) : "0";
    cHead.append(el("span", "badge info", `${latestVal} ${def.unit}`));
    const body = el("div", "card-body");
    const box = el("div", "chart-box");
    renderTimeSeriesChart(box, filtered, {
      valueKey: def.key,
      label: def.title,
      unit: def.unit,
      color: def.color,
      decimals: def.decimals,
    });
    body.append(box);
    card.append(cHead, body);
    grid.append(card);
  }
  root.append(grid);
}

export function renderAttackDetection(root) {
  const episodes = getAttackLifecycleRows();
  const card = el("div", "card");
  const head = el("div", "card-header");
  head.append(el("h3", "card-title", "Attack Detection & Lifecycle"));
  const activeCount = episodes.filter((e) => e.status === "ACTIVE").length;
  head.append(
    el("span", `badge ${activeCount ? "attack" : "normal"}`, activeCount ? `${activeCount} Active` : "No Active Attacks")
  );
  card.append(head);

  if (!episodes.length) {
    card.append(el("div", "empty-state", "No threshold breaches or attacks detected yet."));
    root.append(card);
    return;
  }

  const wrap = el("div", "table-wrap");
  const table = el("table");
  table.innerHTML = `
    <thead>
      <tr>
        <th>Attack Type</th>
        <th>Destination IP</th>
        <th>Source IPs</th>
        <th>Severity</th>
        <th>Status</th>
        <th>Detected At</th>
        <th>Recovered At</th>
      </tr>
    </thead>`;
  const tbody = el("tbody");
  for (const ep of episodes) {
    const tr = el("tr");
    const sevClass = ep.severity === "High" ? "high" : ep.severity === "Medium" ? "medium" : "normal";
    const statusClass = ep.status === "ACTIVE" ? "attack" : "recovery";

    const tdSev = el("td");
    tdSev.append(el("span", `badge ${sevClass}`, ep.severity));

    const tdStatus = el("td");
    tdStatus.append(el("span", `badge ${statusClass}`, ep.status));

    tr.append(
      el("td", "", fmtAttackType(ep.attackType)),
      el("td", "mono", ep.ip),
      el("td", "", String(ep.sourceCount)),
      tdSev,
      tdStatus,
      el("td", "", fmtTime(ep.detectedAt)),
      el("td", "", fmtTime(ep.recoveredAt))
    );
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(table);
  card.append(wrap);
  root.append(card);
}

export function renderAttackHistory(root, onFilterChange, onExportCsv) {
  const filters = state.historyFilters;
  const card = el("div", "card");
  const head = el("div", "card-header");
  head.append(el("h3", "card-title", "Event History Log"));

  const toolbar = el("div", "toolbar");
  const searchInput = el("input", "input");
  searchInput.type = "search";
  searchInput.placeholder = "Search IP or type...";
  searchInput.value = filters.search;
  searchInput.oninput = (e) => onFilterChange({ search: e.target.value });

  const kindSel = el("select", "select");
  for (const [val, label] of [
    ["all", "All events"],
    ["attack", "Attacks only"],
    ["recovery", "Recoveries only"],
  ]) {
    const opt = el("option", "", label);
    opt.value = val;
    opt.selected = filters.kind === val;
    kindSel.append(opt);
  }
  kindSel.onchange = (e) => onFilterChange({ kind: e.target.value });

  const typeSel = el("select", "select");
  for (const [val, label] of [
    ["all", "All types"],
    ["syn_flood", "SYN Flood"],
    ["udp_flood", "UDP Flood"],
    ["icmp_flood", "ICMP Flood"],
    ["unknown", "Unknown"],
  ]) {
    const opt = el("option", "", label);
    opt.value = val;
    opt.selected = filters.attackType === val;
    typeSel.append(opt);
  }
  typeSel.onchange = (e) => onFilterChange({ attackType: e.target.value });

  const fromInput = el("input", "input");
  fromInput.type = "datetime-local";
  fromInput.title = "From date/time";
  fromInput.value = filters.fromTime;
  fromInput.onchange = (e) => onFilterChange({ fromTime: e.target.value });

  const toInput = el("input", "input");
  toInput.type = "datetime-local";
  toInput.title = "To date/time";
  toInput.value = filters.toTime;
  toInput.onchange = (e) => onFilterChange({ toTime: e.target.value });

  const exportBtn = el("button", "btn", "Export CSV");
  exportBtn.onclick = () => onExportCsv(filteredEvents);

  toolbar.append(searchInput, kindSel, typeSel, fromInput, toInput, exportBtn);
  head.append(toolbar);
  card.append(head);

  const q = filters.search.trim().toLowerCase();
  const fromSec = filters.fromTime ? new Date(filters.fromTime).getTime() / 1000 : null;
  const toSec = filters.toTime ? new Date(filters.toTime).getTime() / 1000 : null;

  const filteredEvents = state.events.filter((ev) => {
    if (filters.kind !== "all" && ev.kind !== filters.kind) return false;
    if (filters.attackType !== "all" && ev.attack_type !== filters.attackType) return false;
    if (fromSec !== null && Number(ev.timestamp) < fromSec) return false;
    if (toSec !== null && Number(ev.timestamp) > toSec) return false;
    if (q) {
      const hay = `${ev.ip} ${ev.attack_type} ${ev.kind}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filteredEvents.length) {
    card.append(el("div", "empty-state", "No events match the current filter criteria."));
    root.append(card);
    return;
  }

  const wrap = el("div", "table-wrap");
  const table = el("table");
  table.innerHTML = `
    <thead>
      <tr>
        <th>Event</th>
        <th>Attack Type</th>
        <th>Destination IP</th>
        <th>PPS</th>
        <th>Mbps</th>
        <th>SYNs</th>
        <th>Sources</th>
        <th>Timestamp</th>
      </tr>
    </thead>`;
  const tbody = el("tbody");
  for (const ev of filteredEvents) {
    const tr = el("tr");
    const tdKind = el("td");
    tdKind.append(el("span", `badge ${ev.kind}`, ev.kind === "attack" ? "Attack" : "Recovery"));
    tr.append(
      tdKind,
      el("td", "", fmtAttackType(ev.attack_type)),
      el("td", "mono", ev.ip),
      el("td", "", Number(ev.rates?.packets_per_second || 0).toFixed(1)),
      el("td", "", Number(ev.rates?.megabits_per_second || 0).toFixed(3)),
      el("td", "", String(ev.rates?.syn_count || 0)),
      el("td", "", String(ev.rates?.unique_source_ips || 0)),
      el("td", "", fmtTime(ev.timestamp))
    );
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(table);
  card.append(wrap);
  root.append(card);
}

export function renderHostAnalysis(root, onSelectHost) {
  const activeIps = getActiveAttackIps();
  const card = el("div", "card");
  const head = el("div", "card-header");
  head.append(el("h3", "card-title", "Monitored Hosts"));
  head.append(el("span", "muted", "Click a host row to inspect traffic details"));
  card.append(head);

  if (!state.hosts.length) {
    card.append(el("div", "empty-state", "No monitored hosts in the current window."));
    root.append(card);
    return;
  }

  const wrap = el("div", "table-wrap");
  const table = el("table");
  table.innerHTML = `
    <thead>
      <tr>
        <th>Destination IP</th>
        <th>Packets/sec</th>
        <th>Mbps</th>
        <th>Flows/sec</th>
        <th>SYN Count</th>
        <th>Sources</th>
        <th>Host Status</th>
      </tr>
    </thead>`;
  const tbody = el("tbody");
  const sorted = [...state.hosts].sort((a, b) => b.packets_per_second - a.packets_per_second);
  for (const h of sorted) {
    const isAttack = activeIps.has(h.ip);
    const tr = el("tr", `clickable ${state.selectedHostIp === h.ip ? "selected" : ""}`);
    tr.onclick = () => onSelectHost(h.ip);
    const tdStatus = el("td");
    tdStatus.append(el("span", `badge ${isAttack ? "attack" : "normal"}`, isAttack ? "Attacking" : "Healthy"));
    tr.append(
      el("td", "mono", h.ip),
      el("td", "", Number(h.packets_per_second).toFixed(1)),
      el("td", "", Number(h.megabits_per_second).toFixed(3)),
      el("td", "", Number(h.flows_per_second).toFixed(1)),
      el("td", "", String(h.syn_count)),
      el("td", "", String(h.unique_source_ips)),
      tdStatus
    );
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(table);
  card.append(wrap);
  root.append(card);

  const selected = state.hosts.find((h) => h.ip === state.selectedHostIp);
  if (selected) {
    const detail = el("div", "card");
    const dHead = el("div", "card-header");
    dHead.append(el("h3", "card-title", `Host Inspector — ${selected.ip}`));
    dHead.append(
      el("span", `badge ${activeIps.has(selected.ip) ? "attack" : "normal"}`, activeIps.has(selected.ip) ? "Active Attack" : "Normal")
    );
    const body = el("div", "card-body");
    const dg = el("div", "detail-grid");
    dg.append(
      kpiCard("Avg Packet Size", `${Number(selected.average_packet_size_bytes || 0).toFixed(1)} B`),
      kpiCard("SYN Ratio", selected.packets_per_second ? `${((selected.syn_count / selected.packets_per_second) * 100).toFixed(1)}%` : "0%"),
      kpiCard("Protocols", Object.entries(selected.protocol_counts || {}).map(([k, v]) => `${k}: ${v}`).join(", ") || "—"),
      kpiCard("Unique Sources", selected.unique_source_ips)
    );
    body.append(dg);
    body.append(el("div", "kpi-label", "Observed Source IPs"));
    const chips = el("div", "ip-chips");
    for (const src of selected.source_ips || []) {
      chips.append(el("span", "ip-chip", src));
    }
    if (!(selected.source_ips || []).length) {
      chips.append(el("span", "muted", "No source IPs recorded in current window."));
    }
    body.append(chips);
    detail.append(dHead, body);
    root.append(detail);
  }
}

export function renderTrafficAnalytics(root) {
  const protoTotals = {};
  let totalPackets = 0;
  let weightedSizeSum = 0;
  let totalSyns = 0;

  for (const h of state.hosts) {
    const pps = Number(h.packets_per_second) || 0;
    totalPackets += pps;
    weightedSizeSum += pps * (Number(h.average_packet_size_bytes) || 0);
    totalSyns += Number(h.syn_count) || 0;
    for (const [proto, count] of Object.entries(h.protocol_counts || {})) {
      protoTotals[proto] = (protoTotals[proto] || 0) + (Number(count) || 0);
    }
  }

  const avgSize = totalPackets > 0 ? weightedSizeSum / totalPackets : 0;
  const synShare = totalPackets > 0 ? (totalSyns / totalPackets) * 100 : 0;

  const kpis = el("div", "kpi-grid");
  kpis.append(
    kpiCard("Average Packet Size", `${avgSize.toFixed(1)} bytes`, "cyan"),
    kpiCard("SYN Share", `${synShare.toFixed(1)}%`, synShare > 70 ? "red" : "green"),
    kpiCard("Distinct Protocols", Object.keys(protoTotals).length, "blue"),
    kpiCard("History Samples", state.history.length, "")
  );
  root.append(kpis);

  const card = el("div", "card");
  card.append(el("div", "card-header").appendChild(el("h3", "card-title", "Protocol Distribution (Current Window)")).parentNode);
  const body = el("div", "card-body");
  const entries = Object.entries(protoTotals).sort((a, b) => b[1] - a[1]);
  const totalProtoPkts = entries.reduce((s, [, v]) => s + v, 0);

  if (!entries.length) {
    body.append(el("div", "empty-state", "No protocol data in the current window."));
  } else {
    for (const [proto, count] of entries) {
      const pct = totalProtoPkts ? (count / totalProtoPkts) * 100 : 0;
      const row = el("div", "bar-row");
      row.append(el("span", "mono", proto));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = `${pct.toFixed(1)}%`;
      track.append(fill);
      row.append(track, el("span", "muted", `${count} (${pct.toFixed(1)}%)`));
      body.append(row);
    }
  }
  card.append(body);
  root.append(card);
}

export function renderMlDetection(root) {
  const ml = state.config?.ml_detector;
  const thresholds = state.config?.thresholds;

  const grid = el("div", "grid-2");

  // Threshold Detector Card
  const thCard = el("div", "card");
  const thHead = el("div", "card-header");
  thHead.append(el("h3", "card-title", "Threshold-Based Detector (AttackDetector)"));
  thHead.append(el("span", "badge normal", "Active"));
  const thBody = el("div", "card-body");
  if (thresholds) {
    thBody.append(
      el("p", "muted", "Rule-based per-host detector with consecutive-breach confirmation."),
      el("p", "mono", `Packets/sec limit: ${thresholds.packets_per_second_per_host}`),
      el("p", "mono", `Mbps limit: ${thresholds.megabits_per_second_per_host}`),
      el("p", "mono", `Flows/sec limit: ${thresholds.flows_per_second_per_host}`),
      el("p", "mono", `Consecutive breaches: ${thresholds.consecutive_breaches}`)
    );
  } else {
    thBody.append(el("p", "muted", "Loading threshold configuration..."));
  }
  thCard.append(thHead, thBody);

  // IsolationForest Card
  const mlCard = el("div", "card");
  const mlHead = el("div", "card-header");
  mlHead.append(el("h3", "card-title", "ML Anomaly Detection (IsolationForest)"));
  const enabled = Boolean(ml?.enabled);
  mlHead.append(el("span", `badge ${enabled ? "normal" : "muted"}`, enabled ? "Active" : "Not Configured"));
  const mlBody = el("div", "card-body");
  mlBody.append(
    el("p", "muted", ml?.note || "IsolationForest status unavailable."),
    el("div", "kpi-label", "Model Feature Vector (6 features)"),
    el("div", "ip-chips")
  );
  const chips = mlBody.lastElementChild;
  for (const fname of ml?.feature_names || []) {
    chips.append(el("span", "ip-chip", fname));
  }
  mlCard.append(mlHead, mlBody);

  grid.append(thCard, mlCard);
  root.append(grid);
}

export function renderSettings(root, onSaveThresholds) {
  const cfg = state.config;
  if (!cfg) {
    root.append(el("div", "empty-state", "Loading configuration from backend..."));
    return;
  }

  // Monitoring overview card
  const infoCard = el("div", "card");
  const infoHead = el("div", "card-header");
  infoHead.append(el("h3", "card-title", "Monitoring Configuration"));
  infoHead.append(el("span", "badge info", `Source: ${cfg.source}`));
  const infoBody = el("div", "card-body");
  const dg = el("div", "detail-grid");
  dg.append(
    kpiCard("Config File", cfg.config_path || "—"),
    kpiCard("Monitored Networks", (cfg.monitored_networks || []).join(", ") || "—"),
    kpiCard("Ban Duration", cfg.ban_duration_seconds ? `${cfg.ban_duration_seconds}s` : "—"),
    kpiCard("Enabled Actions", (cfg.actions || []).filter((a) => a.enabled).map((a) => a.name).join(", ") || "None")
  );
  infoBody.append(dg);
  infoCard.append(infoHead, infoBody);
  root.append(infoCard);

  // Thresholds editor card
  const th = cfg.thresholds;
  if (!th) return;

  const formCard = el("div", "card");
  const fHead = el("div", "card-header");
  fHead.append(el("h3", "card-title", "Detection Thresholds (Live Runtime)"));
  formCard.append(fHead);

  const form = el("form", "card-body");
  const fGrid = el("div", "form-grid");

  const makeField = (id, label, value, step = "1", min = "1", hint = "") => {
    const f = el("div", "field");
    const lbl = el("label", "", label);
    lbl.htmlFor = id;
    const inp = el("input", "input");
    inp.id = id;
    inp.type = "number";
    inp.step = step;
    if (min !== null) inp.min = min;
    inp.value = value ?? "";
    f.append(lbl, inp);
    if (hint) f.append(el("span", "field-hint", hint));
    return { field: f, input: inp };
  };

  const pps = makeField("th-pps", "Packets / sec per host", th.packets_per_second_per_host, "1", "1");
  const mbps = makeField("th-mbps", "Mbps per host", th.megabits_per_second_per_host, "0.1", "0.001");
  const flows = makeField("th-flows", "Flows / sec per host", th.flows_per_second_per_host, "1", "1");
  const consec = makeField("th-consec", "Consecutive breaches", th.consecutive_breaches, "1", "1", "Seconds required before confirming attack");
  const synRatio = makeField("th-syn-ratio", "SYN ratio threshold (optional, 0–1)", th.syn_ratio_threshold_per_host ?? "", "0.05", "0", "Leave blank to disable");
  synRatio.input.max = "1";

  fGrid.append(pps.field, mbps.field, flows.field, consec.field, synRatio.field);
  form.append(fGrid);

  const feedback = el("div");
  const actionsRow = el("div", "toolbar");
  actionsRow.style.marginTop = "16px";
  const saveBtn = el("button", "btn btn-primary", "Apply Thresholds");
  saveBtn.type = "submit";
  actionsRow.append(saveBtn);
  form.append(actionsRow, feedback);

  form.onsubmit = async (e) => {
    e.preventDefault();
    feedback.className = "";
    feedback.textContent = "";

    const ppsVal = Number(pps.input.value);
    const mbpsVal = Number(mbps.input.value);
    const flowsVal = Number(flows.input.value);
    const consecVal = Number(consec.input.value);
    const synRaw = synRatio.input.value.trim();
    const synVal = synRaw === "" ? null : Number(synRaw);

    if (!Number.isInteger(ppsVal) || ppsVal <= 0) {
      feedback.className = "form-feedback err";
      feedback.textContent = "Packets/sec must be a positive integer.";
      return;
    }
    if (!Number.isFinite(mbpsVal) || mbpsVal <= 0) {
      feedback.className = "form-feedback err";
      feedback.textContent = "Mbps must be greater than 0.";
      return;
    }
    if (!Number.isInteger(flowsVal) || flowsVal <= 0) {
      feedback.className = "form-feedback err";
      feedback.textContent = "Flows/sec must be a positive integer.";
      return;
    }
    if (!Number.isInteger(consecVal) || consecVal < 1) {
      feedback.className = "form-feedback err";
      feedback.textContent = "Consecutive breaches must be an integer >= 1.";
      return;
    }
    if (synVal !== null && (!Number.isFinite(synVal) || synVal < 0 || synVal > 1)) {
      feedback.className = "form-feedback err";
      feedback.textContent = "SYN ratio threshold must be between 0 and 1.";
      return;
    }

    const result = await onSaveThresholds({
      packets_per_second_per_host: ppsVal,
      megabits_per_second_per_host: mbpsVal,
      flows_per_second_per_host: flowsVal,
      consecutive_breaches: consecVal,
      syn_ratio_threshold_per_host: synVal,
    });
    if (result.ok) {
      feedback.className = "form-feedback ok";
      feedback.textContent = "Thresholds updated on active detector.";
    } else {
      feedback.className = "form-feedback err";
      feedback.textContent = result.error || "Failed to update thresholds.";
    }
  };

  formCard.append(form);
  root.append(formCard);
}
