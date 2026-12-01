export function renderTimeSeriesChart(container, points, {
  valueKey,
  label,
  unit = "",
  color = "#22d3ee",
  decimals = 1,
}) {
  if (!container) return;
  container.replaceChildren();

  if (!points.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Waiting for time-series samples from backend...";
    container.append(empty);
    return;
  }

  const width = 640;
  const height = 210;
  const pad = { top: 16, right: 16, bottom: 28, left: 54 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;

  const values = points.map((p) => Number(p[valueKey]) || 0);
  const maxVal = Math.max(...values, 1);
  const minTs = points[0].timestamp;
  const maxTs = points[points.length - 1].timestamp;
  const spanTs = Math.max(maxTs - minTs, 1);

  const coords = points.map((p, idx) => {
    const x =
      points.length === 1
        ? pad.left + innerW / 2
        : pad.left + ((p.timestamp - minTs) / spanTs) * innerW;
    const y = pad.top + innerH - ((Number(p[valueKey]) || 0) / maxVal) * innerH;
    return { x, y, point: p, idx };
  });

  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.classList.add("chart-svg");

  // Gridlines & Y labels
  for (let step = 0; step <= 4; step++) {
    const frac = step / 4;
    const y = pad.top + innerH * (1 - frac);
    const val = maxVal * frac;

    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", pad.left);
    line.setAttribute("x2", width - pad.right);
    line.setAttribute("y1", y);
    line.setAttribute("y2", y);
    line.setAttribute("stroke", "#1e2d45");
    line.setAttribute("stroke-dasharray", step === 0 ? "" : "3 3");
    svg.append(line);

    const txt = document.createElementNS(ns, "text");
    txt.setAttribute("x", pad.left - 8);
    txt.setAttribute("y", y + 4);
    txt.setAttribute("text-anchor", "end");
    txt.setAttribute("fill", "#647896");
    txt.setAttribute("font-size", "10");
    txt.textContent = val >= 1000 ? `${(val / 1000).toFixed(1)}k` : val.toFixed(decimals);
    svg.append(txt);
  }

  // Area & Line
  if (coords.length > 1) {
    const pathD = coords
      .map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`)
      .join(" ");
    const areaD = `${pathD} L${coords[coords.length - 1].x.toFixed(1)},${
      pad.top + innerH
    } L${coords[0].x.toFixed(1)},${pad.top + innerH} Z`;

    const area = document.createElementNS(ns, "path");
    area.setAttribute("d", areaD);
    area.setAttribute("fill", color);
    area.setAttribute("fill-opacity", "0.14");
    svg.append(area);

    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", pathD);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", color);
    path.setAttribute("stroke-width", "2");
    svg.append(path);
  }

  // Dots for sparse data or last point
  for (const c of coords) {
    if (coords.length <= 25 || c === coords[coords.length - 1]) {
      const dot = document.createElementNS(ns, "circle");
      dot.setAttribute("cx", c.x);
      dot.setAttribute("cy", c.y);
      dot.setAttribute("r", coords.length === 1 ? "4.5" : "3");
      dot.setAttribute("fill", color);
      svg.append(dot);
    }
  }

  // X axis start/end timestamps
  const startTxt = document.createElementNS(ns, "text");
  startTxt.setAttribute("x", pad.left);
  startTxt.setAttribute("y", height - 6);
  startTxt.setAttribute("fill", "#647896");
  startTxt.setAttribute("font-size", "10");
  startTxt.textContent = new Date(minTs * 1000).toLocaleTimeString();
  svg.append(startTxt);

  const endTxt = document.createElementNS(ns, "text");
  endTxt.setAttribute("x", width - pad.right);
  endTxt.setAttribute("y", height - 6);
  endTxt.setAttribute("text-anchor", "end");
  endTxt.setAttribute("fill", "#647896");
  endTxt.setAttribute("font-size", "10");
  endTxt.textContent = new Date(maxTs * 1000).toLocaleTimeString();
  svg.append(endTxt);

  const tooltip = document.createElement("div");
  tooltip.className = "chart-tooltip";

  svg.addEventListener("mousemove", (evt) => {
    const rect = svg.getBoundingClientRect();
    const mouseX = ((evt.clientX - rect.left) / rect.width) * width;
    let nearest = coords[0];
    let bestDist = Infinity;
    for (const c of coords) {
      const dist = Math.abs(c.x - mouseX);
      if (dist < bestDist) {
        bestDist = dist;
        nearest = c;
      }
    }
    const val = (Number(nearest.point[valueKey]) || 0).toFixed(decimals);
    const ts = new Date(nearest.point.timestamp * 1000).toLocaleTimeString();
    tooltip.textContent = `${label}: ${val}${unit ? " " + unit : ""} · ${ts}`;
    tooltip.style.display = "block";
    tooltip.style.left = `${Math.min(evt.offsetX + 12, rect.width - 170)}px`;
    tooltip.style.top = `${Math.max(evt.offsetY - 30, 4)}px`;
  });

  svg.addEventListener("mouseleave", () => {
    tooltip.style.display = "none";
  });

  container.append(svg, tooltip);
}

export function renderDonutChart(container, entries, {
  label = "Protocol Distribution",
  innerRadiusRatio = 0.62,
} = {}) {
  if (!container) return;
  container.replaceChildren();

  const validEntries = entries.filter((e) => Number(e.value) > 0);
  const total = validEntries.reduce((s, e) => s + Number(e.value), 0);

  if (!validEntries.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No protocol data in the current window.";
    container.append(empty);
    return;
  }

  const width = 260;
  const height = 260;
  const cx = width / 2;
  const cy = height / 2;
  const outerR = Math.min(width, height) / 2 - 14;
  const innerR = outerR * innerRadiusRatio;

  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.classList.add("chart-svg");

  // Center hole
  const hole = document.createElementNS(ns, "circle");
  hole.setAttribute("cx", cx);
  hole.setAttribute("cy", cy);
  hole.setAttribute("r", innerR);
  hole.setAttribute("fill", "#0b1220");
  svg.append(hole);

  // Center label
  const centerText = document.createElementNS(ns, "text");
  centerText.setAttribute("x", cx);
  centerText.setAttribute("y", cy - 6);
  centerText.setAttribute("text-anchor", "middle");
  centerText.setAttribute("fill", "#edf4ff");
  centerText.setAttribute("font-size", "13");
  centerText.setAttribute("font-weight", "780");
  centerText.textContent = label;
  svg.append(centerText);

  const centerValue = document.createElementNS(ns, "text");
  centerValue.setAttribute("x", cx);
  centerValue.setAttribute("y", cy + 10);
  centerValue.setAttribute("text-anchor", "middle");
  centerValue.setAttribute("fill", "#a2b4ce");
  centerValue.setAttribute("font-size", "10");
  centerValue.textContent = `Total ${total.toLocaleString()}`;
  svg.append(centerValue);

  // Slices
  let startAngle = -Math.PI / 2;
  const slicePaths = [];
  const sliceLabels = [];

  for (const entry of validEntries) {
    const value = Number(entry.value);
    const sliceAngle = (value / total) * 2 * Math.PI;
    const endAngle = startAngle + sliceAngle;

    const x1 = cx + outerR * Math.cos(startAngle);
    const y1 = cy + outerR * Math.sin(startAngle);
    const x2 = cx + outerR * Math.cos(endAngle);
    const y2 = cy + outerR * Math.sin(endAngle);
    const x1i = cx + innerR * Math.cos(startAngle);
    const y1i = cy + innerR * Math.sin(startAngle);
    const x2i = cx + innerR * Math.cos(endAngle);
    const y2i = cy + innerR * Math.sin(endAngle);
    const largeArc = sliceAngle > Math.PI ? 1 : 0;

    const pathD = [
      "M", x1, y1,
      "A", outerR, outerR, "0", largeArc, "1", x2, y2,
      "L", x2i, y2i,
      "A", innerR, innerR, "0", largeArc, "0", x1i, y1i,
      "Z",
    ].join(" ");

    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", pathD);
    path.setAttribute("fill", entry.color || "#5794ff");
    path.setAttribute("stroke", "#0b1220");
    path.setAttribute("stroke-width", "2");
    svg.append(path);

    const midAngle = startAngle + sliceAngle / 2;
    const lx = cx + (outerR + 22) * Math.cos(midAngle);
    const ly = cy + (outerR + 22) * Math.sin(midAngle);
    const pct = ((value / total) * 100).toFixed(1);

    sliceLabels.push({ entry, lx, ly, pct });

    startAngle = endAngle;
  }

  // Legend (right side)
  const legend = document.createElement("div");
  legend.className = "donut-legend";
  for (const { entry, lx, ly, pct } of sliceLabels) {
    const item = document.createElement("div");
    item.className = "donut-legend-item";
    const dot = document.createElement("div");
    dot.className = "donut-legend-dot";
    dot.style.backgroundColor = entry.color || "#5794ff";
    const txt = document.createElement("div");
    txt.className = "donut-legend-text";
    txt.textContent = `${entry.label} — ${pct}%`;
    item.append(dot, txt);
    legend.append(item);
  }

  container.append(svg, legend);
}
