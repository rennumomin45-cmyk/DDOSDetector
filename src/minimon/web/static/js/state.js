const MAX_HISTORY_POINTS = 3600;
const MAX_EVENTS = 500;

export const state = {
  activeView: "overview",
  sidebarCollapsed: false,
  mobileMenuOpen: false,
  connection: "connecting",
  connectionError: null,
  lastTimestamp: null,
  hosts: [],
  history: [],
  events: [],
  config: null,
  selectedHostIp: null,
  timeWindowSeconds: 300,
  historyFilters: {
    search: "",
    kind: "all",
    attackType: "all",
    fromTime: "",
    toTime: "",
  },
};

const eventKeys = new Set();

export function applySnapshot(update) {
  if (update.type === "error") {
    state.connection = "error";
    state.connectionError = update.error || "Monitor stream error";
    return;
  }

  state.connection = "connected";
  state.connectionError = null;
  state.lastTimestamp = Number(update.timestamp) || Date.now() / 1000;
  state.hosts = Array.isArray(update.hosts) ? update.hosts : [];

  const totals = state.hosts.reduce(
    (acc, host) => {
      acc.pps += Number(host.packets_per_second) || 0;
      acc.mbps += Number(host.megabits_per_second) || 0;
      acc.flows += Number(host.flows_per_second) || 0;
      acc.syns += Number(host.syn_count) || 0;
      for (const [proto, count] of Object.entries(host.protocol_counts || {})) {
        acc.protocols[proto] = (acc.protocols[proto] || 0) + (Number(count) || 0);
      }
      return acc;
    },
    { pps: 0, mbps: 0, flows: 0, syns: 0, protocols: {} }
  );

  const lastPoint = state.history[state.history.length - 1];
  if (!lastPoint || lastPoint.timestamp !== state.lastTimestamp) {
    state.history.push({
      timestamp: state.lastTimestamp,
      totalPps: totals.pps,
      totalMbps: totals.mbps,
      totalFlows: totals.flows,
      totalSyns: totals.syns,
      hostCount: state.hosts.length,
      protocols: totals.protocols,
    });
    if (state.history.length > MAX_HISTORY_POINTS) {
      state.history.shift();
    }
  }

  for (const ev of update.events || []) {
    const key = `${ev.kind}|${ev.ip}|${ev.attack_type}|${ev.timestamp}`;
    if (!eventKeys.has(key)) {
      eventKeys.add(key);
      state.events.unshift(ev);
    }
  }
  state.events.sort((a, b) => Number(b.timestamp) - Number(a.timestamp));
  if (state.events.length > MAX_EVENTS) {
    state.events.length = MAX_EVENTS;
  }

  if (
    state.selectedHostIp &&
    !state.hosts.some((h) => h.ip === state.selectedHostIp)
  ) {
    state.selectedHostIp = state.hosts[0]?.ip || null;
  } else if (!state.selectedHostIp && state.hosts.length > 0) {
    state.selectedHostIp = state.hosts[0].ip;
  }
}

export function getAttackLifecycleRows() {
  const byKey = new Map();
  const chronological = [...state.events].sort(
    (a, b) => Number(a.timestamp) - Number(b.timestamp)
  );
  const episodes = [];

  for (const ev of chronological) {
    const key = `${ev.ip}|${ev.attack_type}`;
    if (ev.kind === "attack") {
      const pps = Number(ev.rates?.packets_per_second) || 0;
      const severity = pps >= 1000 ? "High" : pps >= 200 ? "Medium" : "Elevated";
      const ep = {
        attackType: ev.attack_type,
        ip: ev.ip,
        sourceCount: Number(ev.rates?.unique_source_ips) || 0,
        detectedAt: ev.timestamp,
        recoveredAt: null,
        status: "ACTIVE",
        severity,
        pps,
      };
      byKey.set(key, ep);
      episodes.push(ep);
    } else if (ev.kind === "recovery") {
      const active = byKey.get(key);
      if (active) {
        active.recoveredAt = ev.timestamp;
        active.status = "RECOVERED";
        byKey.delete(key);
      } else {
        episodes.push({
          attackType: ev.attack_type,
          ip: ev.ip,
          sourceCount: Number(ev.rates?.unique_source_ips) || 0,
          detectedAt: null,
          recoveredAt: ev.timestamp,
          status: "RECOVERED",
          severity: "Normal",
          pps: 0,
        });
      }
    }
  }
  return episodes.reverse();
}

export function getActiveAttackIps() {
  const active = new Set();
  for (const row of getAttackLifecycleRows()) {
    if (row.status === "ACTIVE") {
      active.add(row.ip);
    }
  }
  return active;
}
