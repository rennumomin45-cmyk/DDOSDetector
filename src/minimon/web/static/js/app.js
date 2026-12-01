import { applySnapshot, getActiveAttackIps, state } from "./state.js";
import {
  renderAttackDetection,
  renderAttackHistory,
  renderHostAnalysis,
  renderLiveMonitoring,
  renderMlDetection,
  renderOverview,
  renderSettings,
  renderTrafficAnalytics,
} from "./views.js";

const VIEW_META = {
  overview: ["Security Operations Dashboard", "Real-time network traffic overview"],
  live: ["Live Network Monitoring", "Interactive traffic charts with time filters"],
  detection: ["Attack Detection", "Active breaches, severity, and recovery tracking"],
  history: ["Attack History", "Searchable and exportable event log"],
  hosts: ["Host Analysis", "Per-destination rates and source inspection"],
  analytics: ["Traffic Analytics", "Protocol breakdown and packet characteristics"],
  ml: ["ML Detection", "IsolationForest status vs threshold-based rules"],
  settings: ["Settings", "Runtime thresholds and monitoring configuration"],
};

export function initApp(createStream, initialView = "overview") {
  const sidebar = document.querySelector("#sidebar");
  const collapseBtn = document.querySelector("#collapse-sidebar");
  const mobileMenuBtn = document.querySelector("#mobile-menu-btn");
  const navButtons = document.querySelectorAll("[data-view]");
  const viewTitle = document.querySelector("#view-title");
  const viewSubtitle = document.querySelector("#view-subtitle");
  const connBadge = document.querySelector("#connection-badge");
  const connText = document.querySelector("#connection-text");
  const sysStatusText = document.querySelector("#system-status-text");
  const lastUpdated = document.querySelector("#last-updated");
  const disconnectBanner = document.querySelector("#disconnect-banner");
  const viewRoot = document.querySelector("#view-root");

  function setView(viewName) {
    state.activeView = viewName;
    state.mobileMenuOpen = false;
    if (sidebar) {
      sidebar.classList.remove("mobile-open");
    }
    navButtons.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    const [title, subtitle] = VIEW_META[viewName] || VIEW_META.overview;
    if (viewTitle) viewTitle.textContent = title;
    if (viewSubtitle) viewSubtitle.textContent = subtitle;
    render();
  }

  function renderConnection() {
    if (connBadge) {
      connBadge.className = `status-badge ${state.connection}`;
    }
    if (state.connection === "connected") {
      if (connText) connText.textContent = "Live";
      if (disconnectBanner) disconnectBanner.hidden = true;
    } else if (state.connection === "reconnecting") {
      if (connText) connText.textContent = "Reconnecting";
      if (disconnectBanner) {
        disconnectBanner.hidden = false;
      }
    } else if (state.connection === "error") {
      if (connText) connText.textContent = "Error";
      if (disconnectBanner) {
        disconnectBanner.hidden = false;
        disconnectBanner.textContent =
          state.connectionError || "Backend stream error.";
      }
    } else {
      if (connText) connText.textContent = "Connecting";
      if (disconnectBanner) disconnectBanner.hidden = true;
    }

    const activeCount = getActiveAttackIps().size;
    if (sysStatusText) {
      sysStatusText.textContent =
        state.connection !== "connected"
          ? "Stream Offline"
          : activeCount > 0
          ? `${activeCount} Active Attack${activeCount > 1 ? "s" : ""}`
          : "System Healthy";
    }

    if (state.lastTimestamp && lastUpdated) {
      lastUpdated.textContent = `Updated ${new Date(
        state.lastTimestamp * 1000
      ).toLocaleTimeString()}`;
    }
  }

  function exportCsv(rows) {
    const header = [
      "kind",
      "attack_type",
      "ip",
      "packets_per_second",
      "megabits_per_second",
      "syn_count",
      "unique_source_ips",
      "timestamp_iso",
    ];
    const lines = [header.join(",")];
    for (const ev of rows) {
      lines.push(
        [
          ev.kind,
          ev.attack_type,
          ev.ip,
          Number(ev.rates?.packets_per_second || 0).toFixed(1),
          Number(ev.rates?.megabits_per_second || 0).toFixed(3),
          ev.rates?.syn_count || 0,
          ev.rates?.unique_source_ips || 0,
          new Date(Number(ev.timestamp) * 1000).toISOString(),
        ].join(",")
      );
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `minimon-events-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function saveThresholds(payload) {
    try {
      const res = await fetch("/api/config/thresholds", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await res.json();
      if (!res.ok) {
        return { ok: false, error: JSON.stringify(body.detail || body) };
      }
      if (state.config) {
        state.config.thresholds = body.thresholds;
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  function render() {
    renderConnection();
    viewRoot.replaceChildren();
    const panel = document.createElement("div");
    panel.className = "view-panel";

    switch (state.activeView) {
      case "overview":
        renderOverview(panel, setView);
        break;
      case "live":
        renderLiveMonitoring(panel, (secs) => {
          state.timeWindowSeconds = secs;
          render();
        });
        break;
      case "detection":
        renderAttackDetection(panel);
        break;
      case "history":
        renderAttackHistory(
          panel,
          (patch) => {
            Object.assign(state.historyFilters, patch);
            render();
          },
          exportCsv
        );
        break;
      case "hosts":
        renderHostAnalysis(panel, (ip) => {
          state.selectedHostIp = ip;
          render();
        });
        break;
      case "analytics":
        renderTrafficAnalytics(panel);
        break;
      case "ml":
        renderMlDetection(panel);
        break;
      case "settings":
        renderSettings(panel, saveThresholds);
        break;
      default:
        renderOverview(panel, setView);
    }
    viewRoot.append(panel);
  }

  if (collapseBtn) {
    collapseBtn.onclick = () => {
      state.sidebarCollapsed = !state.sidebarCollapsed;
      if (sidebar) {
        sidebar.classList.toggle("collapsed", state.sidebarCollapsed);
      }
    };
  }

  if (mobileMenuBtn) {
    mobileMenuBtn.onclick = () => {
      state.mobileMenuOpen = !state.mobileMenuOpen;
      if (sidebar) {
        sidebar.classList.toggle("mobile-open", state.mobileMenuOpen);
      }
    };
  }

  navButtons.forEach((btn) => {
    btn.onclick = () => setView(btn.dataset.view);
  });

  fetch("/api/config")
    .then((r) => (r.ok ? r.json() : null))
    .then((cfg) => {
      if (cfg) {
        state.config = cfg;
        render();
      }
    })
    .catch(() => {});

  const stream = createStream();
  stream.onopen = () => {
    state.connection = "connected";
    state.connectionError = null;
    renderConnection();
  };
  stream.onerror = () => {
    state.connection = "reconnecting";
    renderConnection();
  };
  stream.onmessage = ({ data }) => {
    try {
      applySnapshot(JSON.parse(data));
      render();
    } catch {
      state.connection = "error";
      state.connectionError = "Received malformed JSON from /api/stream.";
      renderConnection();
    }
  };

  setView(initialView);
}
