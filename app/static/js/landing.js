(function () {
"use strict";
var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
var finePointer = window.matchMedia && window.matchMedia("(pointer: fine)").matches;
function $(s) { return document.querySelector(s); }
function $$(s) { return Array.prototype.slice.call(document.querySelectorAll(s)); }
var hasGsap = typeof window.gsap !== "undefined" && typeof window.ScrollTrigger !== "undefined";
var hasLenis = typeof window.Lenis !== "undefined";
var lenis = null;

/* ---------- Preloader: counter + curtain split, always resolves ---------- */
var pre = $("#preloader"), preNum = $("#preNum"), preDone = false;
function finishPreloader() {
  if (preDone || !pre) return;
  preDone = true;
  pre.classList.add("done");
  setTimeout(function () { pre.classList.add("gone"); }, 900);
  heroIntro();
}
if (reduced) { finishPreloader(); }
else {
  var p = 0;
  var preTimer = setInterval(function () {
    p = Math.min(100, p + Math.ceil(Math.random() * 12) + 5);
    if (preNum) preNum.textContent = p;
    if (p >= 100) { clearInterval(preTimer); setTimeout(finishPreloader, 160); }
  }, 60);
  setTimeout(finishPreloader, 3200); /* hard fallback */
}

/* ---------- Mobile menu (class-based overlay) ---------- */
var menuBtn = $("#menuBtn"), mobileMenu = $("#mobileMenu"), menuClose = $("#menuClose");
function setMenu(open) {
  if (!mobileMenu || !menuBtn) return;
  mobileMenu.classList.toggle("open", open);
  menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
  menuBtn.setAttribute("aria-label", open ? "Close menu" : "Open menu");
}
if (menuBtn) menuBtn.addEventListener("click", function () { setMenu(!mobileMenu.classList.contains("open")); });
if (menuClose) menuClose.addEventListener("click", function () { setMenu(false); });
if (mobileMenu) mobileMenu.addEventListener("click", function (e) { if (e.target.closest("a")) setMenu(false); });
document.addEventListener("keydown", function (e) { if (e.key === "Escape") setMenu(false); });

/* ---------- Anchor navigation via Lenis when available ---------- */
function goTo(target) {
  var el = typeof target === "string" ? $(target) : target;
  if (!el) return;
  if (lenis) lenis.scrollTo(el, { offset: -70 });
  else el.scrollIntoView({ behavior: reduced ? "auto" : "smooth" });
}
$$('a[href^="#"]').forEach(function (a) {
  a.addEventListener("click", function (e) {
    var href = a.getAttribute("href");
    if (href && href.length > 1 && $(href)) { e.preventDefault(); goTo(href); }
  });
});

/* ---------- Curtain transition into /login ---------- */
var curtain = $("#curtain"), navigating = false;
function launchTransition(href) {
  if (navigating) return;
  navigating = true;
  if (reduced || !hasGsap || !curtain) { window.location.href = href; return; }
  curtain.classList.add("active");
  gsap.fromTo(".curtain-panel", { scaleY: 0 }, {
    scaleY: 1, duration: 0.55, ease: "power3.inOut",
    onComplete: function () { window.location.href = href; }
  });
}
$$(".launch-link").forEach(function (a) {
  a.addEventListener("click", function (e) { e.preventDefault(); launchTransition(a.getAttribute("href") || "/login"); });
});

/* ---------- Custom cursor: lerp follow, grows with labels ---------- */
var cursor = $("#cursor"), cursorLabel = $("#cursorLabel");
var mouseX = -100, mouseY = -100, curX = -100, curY = -100, cursorSeen = false;
if (cursor && finePointer && !reduced) {
  document.addEventListener("mousemove", function (e) {
    mouseX = e.clientX; mouseY = e.clientY;
    if (!cursorSeen) { cursorSeen = true; curX = mouseX; curY = mouseY; cursor.style.opacity = "1"; }
  });
  document.addEventListener("mouseover", function (e) {
    var labelled = e.target.closest ? e.target.closest("[data-cursor]") : null;
    var interactive = e.target.closest ? e.target.closest("a,button,.tcard,.hcard") : null;
    if (labelled) { cursor.classList.add("grow"); cursor.classList.remove("hovering"); if (cursorLabel) cursorLabel.textContent = labelled.getAttribute("data-cursor") || ""; }
    else if (interactive) { cursor.classList.add("hovering"); cursor.classList.remove("grow"); }
    else { cursor.classList.remove("grow"); cursor.classList.remove("hovering"); }
  });
  (function cursorLoop() {
    curX += (mouseX - curX) * 0.16;
    curY += (mouseY - curY) * 0.16;
    cursor.style.transform = "translate3d(" + (curX - cursor.offsetWidth / 2) + "px," + (curY - cursor.offsetHeight / 2) + "px,0)";
    requestAnimationFrame(cursorLoop);
  })();
} else if (cursor) { cursor.style.display = "none"; }

/* ---------- Magnetic buttons + wordmark tilt (transform only) ---------- */
var wordmark = $("#wordmark"), heroContent = $("#heroContent");
var tiltX = 0, tiltY = 0, tiltTX = 0, tiltTY = 0;
if (finePointer && !reduced) {
  $$(".magnetic").forEach(function (el) {
    el.addEventListener("mousemove", function (e) {
      var r = el.getBoundingClientRect();
      el.style.transform = "translate(" + ((e.clientX - r.left - r.width / 2) * 0.18) + "px," + ((e.clientY - r.top - r.height / 2) * 0.18) + "px)";
    });
    el.addEventListener("mouseleave", function () { el.style.transform = ""; });
  });
  var heroScene = $("#heroScene");
  if (heroScene) heroScene.addEventListener("mousemove", function (e) {
    var r = heroScene.getBoundingClientRect();
    tiltTX = ((e.clientX - r.left) / r.width - 0.5) * 10;
    tiltTY = ((e.clientY - r.top) / r.height - 0.5) * -6;
    parTX = ((e.clientX - r.left) / r.width - 0.5) * 26;
    parTY = ((e.clientY - r.top) / r.height - 0.5) * 16;
  });
}

/* ---------- Rotating words ---------- */
var words = ["floods", "spoofing", "spikes", "the next attack"], wi = 0, rw = $("#rotWord");
if (rw && !reduced) {
  setInterval(function () {
    rw.classList.add("out");
    setTimeout(function () { wi = (wi + 1) % words.length; rw.textContent = words[wi]; rw.classList.remove("out"); }, 460);
  }, 2600);
}

/* ---------- Shared canvas network (scenes 1-3) ---------- */
var canvas = $("#netCanvas"), ctx = canvas ? canvas.getContext("2d") : null;
var MAXP = 220, activeCount = MAXP, linesEnabled = true;
var px = new Float32Array(MAXP), py = new Float32Array(MAXP), pvx = new Float32Array(MAXP), pvy = new Float32Array(MAXP);
var ptype = new Uint8Array(MAXP), pstate = new Uint8Array(MAXP), ptag = new Uint8Array(MAXP), palpha = new Float32Array(MAXP), pseed = new Float32Array(MAXP);
var TAGS = ["SYN", "UDP", "ICMP", "HTTP"];
var W = 0, H = 0, dpr = Math.min(window.devicePixelRatio || 1, 2);
var parTX = 0, parTY = 0, parX = 0, parY = 0;
var sceneP = 0;            /* scrub progress 0..1 across scenes 2-3 */
var canvasVisible = true, canvasRunning = false, frameCount = 0, frameTimeAcc = 0, lastT = 0, fpsChecked = 0;
var ecgPhase = 0, ringR = 0;

function chaosAt(p) {
  if (p < 0.14) return 0;
  if (p < 0.55) return (p - 0.14) / 0.41;
  if (p < 0.68) return 1;
  if (p < 0.92) return 1 - (p - 0.68) / 0.24;
  return 0;
}
function rand(a, b) { return a + Math.random() * (b - a); }
function initParticles() {
  for (var i = 0; i < MAXP; i++) {
    px[i] = Math.random() * W; py[i] = Math.random() * H;
    pvx[i] = rand(-0.25, 0.25); pvy[i] = rand(-0.25, 0.25);
    ptype[i] = i % 5 === 0 ? 1 : 0; /* every 5th is a potential attacker */
    pstate[i] = 0; ptag[i] = i % 4; palpha[i] = 1; pseed[i] = Math.random() * 100;
  }
}
function spawnAttacker(i) {
  var edge = Math.floor(Math.random() * 4);
  if (edge === 0) { px[i] = -10; py[i] = Math.random() * H; }
  else if (edge === 1) { px[i] = W + 10; py[i] = Math.random() * H; }
  else if (edge === 2) { px[i] = Math.random() * W; py[i] = -10; }
  else { px[i] = Math.random() * W; py[i] = H + 10; }
  pstate[i] = 1; palpha[i] = 1;
}
function sizeCanvas() {
  if (!canvas) return;
  var r = canvas.parentElement.getBoundingClientRect();
  W = Math.max(320, r.width); H = Math.max(320, r.height);
  canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}
function drawFrame(now) {
  if (!ctx) return;
  var chaos = chaosAt(sceneP);
  var detect = sceneP > 0.62 && sceneP < 0.95;
  var cx = W / 2, cy = H * 0.52;
  ctx.clearRect(0, 0, W, H);

  /* FPS monitor: step particle count down on slow devices */
  if (lastT) { frameTimeAcc += now - lastT; frameCount++; }
  lastT = now;
  if (frameCount >= 60) {
    var avgFps = 60000 / Math.max(1, frameTimeAcc);
    if (avgFps < 45 && activeCount > 80) { activeCount = Math.max(80, activeCount - 40); }
    linesEnabled = avgFps >= 50;
    frameCount = 0; frameTimeAcc = 0; fpsChecked++;
  }

  parX += (parTX - parX) * 0.05; parY += (parTY - parY) * 0.05;
  tiltX += (tiltTX - tiltX) * 0.06; tiltY += (tiltTY - tiltY) * 0.06;
  if (wordmark && !reduced) wordmark.style.transform = "rotateY(" + tiltX.toFixed(2) + "deg) rotateX(" + tiltY.toFixed(2) + "deg)";

  var speedMul = 1 + chaos * 3.2;
  var maxDist = 110, maxDist2 = maxDist * maxDist;

  /* links between calm particles */
  if (linesEnabled) {
    ctx.lineWidth = 1;
    for (var i = 0; i < activeCount; i++) {
      if (ptype[i] === 1 && pstate[i] !== 0) continue;
      for (var j = i + 1; j < activeCount; j++) {
        if (ptype[j] === 1 && pstate[j] !== 0) continue;
        var dx = px[i] - px[j], dy = py[i] - py[j], d2 = dx * dx + dy * dy;
        if (d2 < maxDist2) {
          ctx.strokeStyle = "rgba(34,211,238," + (0.16 * (1 - d2 / maxDist2)).toFixed(3) + ")";
          ctx.beginPath();
          ctx.moveTo(px[i] + parX * 0.3, py[i] + parY * 0.3);
          ctx.lineTo(px[j] + parX * 0.3, py[j] + parY * 0.3);
          ctx.stroke();
        }
      }
    }
  }

  /* radar ring during detection phase */
  if (detect) {
    ringR += 3.2;
    if (ringR > Math.max(W, H) * 0.75) ringR = 0;
    ctx.strokeStyle = "rgba(245,158,11,.55)"; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.arc(cx, cy, ringR, 0, Math.PI * 2); ctx.stroke();
    ctx.strokeStyle = "rgba(245,158,11,.2)";
    ctx.beginPath(); ctx.arc(cx, cy, ringR * 0.7, 0, Math.PI * 2); ctx.stroke();
  } else { ringR = 0; }

  /* particles */
  for (var k = 0; k < activeCount; k++) {
    var isAttacker = ptype[k] === 1;
    if (isAttacker && chaos > 0.05 && pstate[k] === 0 && Math.random() < chaos * 0.06) spawnAttacker(k);
    if (isAttacker && pstate[k] === 1) {
      var adx = cx - px[k], ady = cy - py[k], ad = Math.sqrt(adx * adx + ady * ady) || 1;
      var sp = (1.1 + chaos * 2.6) * (0.7 + (pseed[k] % 0.6));
      px[k] += (adx / ad) * sp; py[k] += (ady / ad) * sp;
      if (detect && ad < ringR && ad > ringR - 60) pstate[k] = 2; /* tagged by the pulse */
      if (ad < 14) { if (detect) pstate[k] = 2; else spawnAttacker(k); }
      if (chaos <= 0.05) { pstate[k] = 0; }
    } else if (isAttacker && pstate[k] === 2) {
      palpha[k] -= 0.012;
      px[k] += pvx[k] * 0.4; py[k] += pvy[k] * 0.4;
      if (palpha[k] <= 0) { pstate[k] = 0; palpha[k] = 1; px[k] = Math.random() * W; py[k] = Math.random() * H; }
    } else {
      px[k] += pvx[k] * speedMul; py[k] += pvy[k] * speedMul;
      if (px[k] < -12) px[k] = W + 12; if (px[k] > W + 12) px[k] = -12;
      if (py[k] < -12) py[k] = H + 12; if (py[k] > H + 12) py[k] = -12;
    }
    var ox = px[k] + parX * (0.2 + (pseed[k] % 0.5)), oy = py[k] + parY * (0.2 + (pseed[k] % 0.5));
    if (isAttacker && pstate[k] === 1) {
      ctx.fillStyle = "rgba(248,113,113,.95)";
      ctx.beginPath(); ctx.arc(ox, oy, 3, 0, Math.PI * 2); ctx.fill();
    } else if (isAttacker && pstate[k] === 2) {
      ctx.fillStyle = "rgba(245,158,11," + Math.max(0, palpha[k]).toFixed(2) + ")";
      ctx.beginPath(); ctx.arc(ox, oy, 3.4, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "rgba(245,158,11," + Math.max(0, palpha[k]).toFixed(2) + ")";
      ctx.font = "700 10px Inter, sans-serif";
      ctx.fillText(TAGS[ptag[k]], ox + 7, oy - 6);
    } else {
      ctx.fillStyle = "rgba(34,211,238,.75)";
      ctx.beginPath(); ctx.arc(ox, oy, 2, 0, Math.PI * 2); ctx.fill();
    }
  }

  /* server node */
  var pulseR = 9 + Math.sin(now / 380) * 2 + chaos * 4;
  ctx.fillStyle = chaos > 0.5 ? "#f87171" : "#f59e0b";
  ctx.beginPath(); ctx.arc(cx, cy, pulseR, 0, Math.PI * 2); ctx.fill();
  ctx.strokeStyle = "rgba(245,158,11,.4)"; ctx.lineWidth = 1.5;
  ctx.beginPath(); ctx.arc(cx, cy, pulseR + 10, 0, Math.PI * 2); ctx.stroke();
  ctx.fillStyle = "rgba(232,238,247,.85)"; ctx.font = "600 11px Inter, sans-serif";
  ctx.fillText("server", cx + 16, cy + 4);

  /* ECG strip: amplitude turns violent with chaos */
  ecgPhase += 0.02 + chaos * 0.05;
  var amp = 8 + chaos * 46, baseY = H * 0.82;
  ctx.strokeStyle = chaos > 0.55 ? "rgba(248,113,113,.9)" : "rgba(245,158,11,.85)";
  ctx.lineWidth = 2; ctx.beginPath();
  for (var ex = 0; ex <= W; ex += 6) {
    var t = ex / W * 6 + ecgPhase;
    var spike = Math.pow(Math.max(0, Math.sin(t * Math.PI * 2)), 18) * amp - Math.pow(Math.max(0, Math.sin(t * Math.PI * 2 + 0.7)), 24) * amp * 0.55;
    var ey = baseY - spike + Math.sin(t * 9) * chaos * 5;
    if (ex === 0) ctx.moveTo(ex, ey); else ctx.lineTo(ex, ey);
  }
  ctx.stroke();

  var tint = $("#redTint");
  if (tint) tint.style.opacity = (chaos * 0.6).toFixed(3);
}
function canvasLoop(now) {
  if (!canvasRunning) return;
  drawFrame(now || performance.now());
  requestAnimationFrame(canvasLoop);
}
function startCanvas() { if (!canvasRunning && ctx && !reduced) { canvasRunning = true; lastT = 0; requestAnimationFrame(canvasLoop); } }
function stopCanvas() { canvasRunning = false; }
if (ctx) {
  sizeCanvas(); initParticles();
  window.addEventListener("resize", function () { sizeCanvas(); if (reduced) drawFrame(performance.now()); });
  if (reduced) { drawFrame(performance.now()); }
  else {
    if ("IntersectionObserver" in window && canvas) {
      new IntersectionObserver(function (es) {
        es.forEach(function (e) { canvasVisible = e.isIntersecting; if (canvasVisible) startCanvas(); else stopCanvas(); });
      }, { threshold: 0.02 }).observe(canvas);
    } else { startCanvas(); }
  }
}

/* ---------- Hero intro (wordmark letters) ---------- */
var introPlayed = false;
function heroIntro() {
  if (introPlayed) return;
  introPlayed = true;
  if (reduced || !hasGsap) return;
  gsap.fromTo(".wm-letter",
    { opacity: 0, y: 60, rotateX: -70 },
    { opacity: 1, y: 0, rotateX: 0, duration: 0.9, stagger: 0.05, ease: "back.out(1.6)" });
  gsap.fromTo(".hero-content .eyebrow, .hero-content .tagline, .hero-content .rotator, .hero-content .hero-cta, .hero-content .hero-sub",
    { opacity: 0, y: 24 },
    { opacity: 1, y: 0, duration: 0.8, stagger: 0.09, delay: 0.35, ease: "power2.out" });
}

/* ---------- Attack mini-visualizations (IO-gated) ---------- */
$$(".viz").forEach(function (cv) {
  var c2 = cv.getContext("2d"); if (!c2) return;
  var type = cv.getAttribute("data-type"), t = 0, running = false;
  var colors = { syn: "#f87171", udp: "#22d3ee", icmp: "#f59e0b", http: "#a78bfa" };
  function frame() {
    t += 0.03;
    c2.clearRect(0, 0, cv.width, cv.height);
    c2.strokeStyle = "rgba(148,163,184,.25)";
    c2.beginPath(); c2.moveTo(0, 120); c2.lineTo(cv.width, 120); c2.stroke();
    for (var i = 0; i < 28; i++) {
      var x = (i * 37 + t * 90) % cv.width;
      var attack = i % 3 !== 0;
      var y = attack ? 40 + Math.sin(t * 4 + i) * 22 : 118 + Math.sin(t * 2 + i) * 6;
      c2.fillStyle = attack ? (colors[type] || "#f87171") : "#34d399";
      c2.beginPath(); c2.arc(x, y, attack ? 4 : 3, 0, Math.PI * 2); c2.fill();
    }
    c2.fillStyle = "#9fb0c3"; c2.font = "11px Inter, sans-serif"; c2.fillText("attack traffic", 10, 18);
    c2.fillStyle = "#34d399"; c2.fillText("normal", 10, 148);
    if (running && !reduced) requestAnimationFrame(frame);
  }
  if (reduced) { frame(); return; }
  if ("IntersectionObserver" in window) {
    new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting && !running) { running = true; frame(); } else if (!e.isIntersecting) { running = false; } });
    }, { threshold: 0.1 }).observe(cv);
  } else { running = true; frame(); }
});

/* ---------- Live preview: deterministic scripted series ---------- */
var SERIES = [];
(function () {
  for (var i = 0; i < 60; i++) {
    var v;
    if (i < 20) v = 120 + Math.round(Math.sin(i * 1.7) * 18);
    else if (i < 28) v = 120 + (i - 19) * 190;
    else if (i < 42) v = 1500 + Math.round(Math.sin(i * 2.3) * 220);
    else if (i < 50) v = 1500 - (i - 41) * 165;
    else v = 140 + Math.round(Math.sin(i * 1.9) * 16);
    SERIES.push(v);
  }
})();
var miniChart = null;
function buildChart() {
  var mc = $("#miniChart");
  if (!mc || typeof Chart === "undefined") return;
  try {
    miniChart = new Chart(mc, {
      type: "line",
      data: { labels: SERIES.map(function (_, i) { return i; }), datasets: [{ label: "packets/sec", data: SERIES.slice(0, 10), borderColor: "#22d3ee", backgroundColor: "rgba(34,211,238,.12)", fill: true, tension: 0.35, pointRadius: 0 }] },
      options: { animation: false, responsive: true, plugins: { legend: { labels: { color: "#e8eef7" } } }, scales: { x: { ticks: { color: "#9fb0c3" } }, y: { ticks: { color: "#9fb0c3" }, suggestedMax: 1800 } } }
    });
  } catch (e) { miniChart = null; }
}
function setPreview(p) {
  var count = Math.max(2, Math.min(60, Math.round(4 + p * 56)));
  var slice = SERIES.slice(0, count);
  var last = slice[slice.length - 1];
  var phase = count < 24 ? "normal" : count < 46 ? "attack" : "recovered";
  var state = $("#miniState"), pps = $("#miniPps"), alerts = $("#miniAlerts"), delay = $("#miniDelay"), msg = $("#miniMsg");
  if (pps) pps.textContent = last;
  if (state) {
    if (phase === "attack") { state.textContent = "UNDER ATTACK"; state.className = "state bad"; }
    else if (phase === "recovered") { state.textContent = "RECOVERED"; state.className = "state rec"; }
    else { state.textContent = "NORMAL"; state.className = "state ok"; }
  }
  if (alerts) alerts.textContent = phase === "normal" ? "0" : "2";
  if (delay) delay.textContent = phase === "normal" ? "—" : "6.0s";
  if (msg) msg.textContent = phase === "attack" ? "Flood signature confirmed over consecutive windows — alert raised with evidence." : phase === "recovered" ? "Traffic back to baseline. Flash crowds remain unflagged." : "Baseline traffic. Model watching.";
  var t1 = $("#toast1"), t2 = $("#toast2"), t3 = $("#toast3");
  if (t1) t1.classList.toggle("show", count >= 26);
  if (t2) t2.classList.toggle("show", count >= 32);
  if (t3) t3.classList.toggle("show", phase === "recovered");
  if (miniChart) {
    miniChart.data.datasets[0].data = slice;
    miniChart.data.datasets[0].borderColor = phase === "attack" ? "#f87171" : "#22d3ee";
    miniChart.update("none");
  }
}
buildChart();
setPreview(reduced ? 0.2 : 0);

/* ---------- Count-ups ---------- */
function setCountsFinal() { $$(".count").forEach(function (el) { el.textContent = el.getAttribute("data-count"); }); }
if (reduced || !hasGsap) {
  if ("IntersectionObserver" in window && !reduced) {
    var ioC = new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        if (!e.isIntersecting) return;
        ioC.unobserve(e.target);
        var target = +e.target.getAttribute("data-count") || 0, c = 0;
        var iv = setInterval(function () { c++; e.target.textContent = c; if (c >= target) clearInterval(iv); }, 160);
      });
    }, { threshold: 0.5 });
    $$(".count").forEach(function (el) { el.textContent = "0"; ioC.observe(el); });
  } else { setCountsFinal(); }
}

/* ---------- Real metrics only ---------- */
function pct(v) { return (typeof v === "number") ? (v <= 1 ? (v * 100).toFixed(2) : v.toFixed(2)) + "%" : "—"; }
fetch("/api/model/metrics").then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
  var note = $("#metricsNote");
  if (!d || !d.available) { if (note) note.textContent = "Measured metrics unavailable — run training (Launch Console → ML Model Evaluation → Retrain) to populate these numbers."; return; }
  var m = (d.models || {})[d.selected_model] || {};
  var a = $("#mAcc"), r = $("#mRec"), f = $("#mFpr"), mo = $("#mModel");
  if (a) a.textContent = pct(m.accuracy);
  if (r) r.textContent = pct(m.recall);
  if (f) f.textContent = pct(m.false_positive_rate);
  if (mo) mo.textContent = (d.selected_model || "").replace(/_/g, " ");
  if (note) note.textContent = "Measured on test set" + (d.trained_at ? (" · trained " + d.trained_at) : "") + (d.dataset && d.dataset.source ? (" · data: " + d.dataset.source) : "") + ".";
}).catch(function () { var note = $("#metricsNote"); if (note) note.textContent = "Measured metrics unavailable — run training to populate these numbers."; });

/* ---------- Team tilt cards ---------- */
if (finePointer && !reduced) {
  $$(".tcard").forEach(function (card) {
    card.addEventListener("mousemove", function (e) {
      var r = card.getBoundingClientRect();
      var rx = ((e.clientY - r.top) / r.height - 0.5) * -8;
      var ry = ((e.clientX - r.left) / r.width - 0.5) * 10;
      card.style.transform = "perspective(800px) rotateX(" + rx.toFixed(2) + "deg) rotateY(" + ry.toFixed(2) + "deg)";
    });
    card.addEventListener("mouseleave", function () { card.style.transform = ""; });
  });
}

/* ---------- Dot navigator ---------- */
var dotBtns = $$("#dotNav button");
dotBtns.forEach(function (b) { b.addEventListener("click", function () { goTo(b.getAttribute("data-target")); }); });
function setActiveDot(target) {
  dotBtns.forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-target") === target); });
}

/* ---------- Fallback preview loop when GSAP is unavailable ---------- */
function fallbackPreview() {
  var p = 0, dir = 1;
  setInterval(function () {
    p += dir * 0.012;
    if (p >= 1) { p = 1; dir = -1; }
    if (p <= 0) { p = 0; dir = 1; }
    setPreview(p);
  }, 90);
}

/* ---------- GSAP scroll story ---------- */
if (hasGsap && !reduced) {
  document.documentElement.classList.add("js-ready");
  gsap.registerPlugin(ScrollTrigger);

  if (hasLenis) {
    lenis = new Lenis({ duration: 1.15, smoothWheel: true });
    lenis.on("scroll", ScrollTrigger.update);
    gsap.ticker.add(function (time) { lenis.raf(time * 1000); });
    gsap.ticker.lagSmoothing(0);
  }

  /* top progress bar — ScrollTrigger only, no raw scroll listeners */
  ScrollTrigger.create({
    start: 0, end: "max",
    onUpdate: function (self) { var bar = $("#progress"); if (bar) bar.style.transform = "scaleX(" + self.progress + ")"; }
  });

  /* Scenes 2-3: pinned hero, scrub drives canvas state + scene words */
  var words = $$(".scene-word");
  var heroTl = gsap.timeline({
    scrollTrigger: {
      trigger: "#heroScene", start: "top top", end: "+=260%", pin: true, scrub: 0.6, anticipatePin: 1,
      onUpdate: function (self) { sceneP = self.progress; }
    }
  });
  heroTl.to("#heroContent", { opacity: 0, y: -60, scale: 0.96, duration: 1.2, ease: "power1.in" }, 0.4);
  heroTl.to(".scroll-cue", { opacity: 0, duration: 0.4 }, 0.4);
  words.forEach(function (w, i) {
    var at = 1.4 + i * 1.55;
    heroTl.fromTo(w, { opacity: 0, y: 70 }, { opacity: 1, y: 0, duration: 0.7, ease: "power2.out" }, at);
    heroTl.to(w, { opacity: 0, y: -70, duration: 0.7, ease: "power2.in" }, at + 0.95);
  });
  heroTl.to("#heroContent", { opacity: 1, y: 0, scale: 1, duration: 1.0, ease: "power1.out" }, 9.3);
  heroTl.to(".scroll-cue", { opacity: 1, duration: 0.4 }, 9.6);

  /* Scene 4: about word scrub + hexagon parallax */
  var about = $("#aboutText");
  if (about) {
    var ws = about.textContent.trim().split(/\s+/);
    about.innerHTML = ws.map(function (w) { return '<span class="about-word">' + w + "</span>"; }).join(" ");
    gsap.to(".about-word", {
      opacity: 1, stagger: 0.05, ease: "none",
      scrollTrigger: { trigger: "#aboutText", start: "top 78%", end: "bottom 40%", scrub: true }
    });
  }
  gsap.to(".hex-a", { yPercent: 60, rotate: 14, ease: "none", scrollTrigger: { trigger: "#about", start: "top bottom", end: "bottom top", scrub: true } });
  gsap.to(".hex-b", { yPercent: -45, rotate: -10, ease: "none", scrollTrigger: { trigger: "#about", start: "top bottom", end: "bottom top", scrub: true } });
  gsap.from(".about .card", { y: 40, opacity: 0, stagger: 0.12, duration: 0.7, ease: "power2.out", scrollTrigger: { trigger: ".about-grid", start: "top 85%" } });

  /* Scene 5: pinned horizontal scroll + per-card play state + progress */
  var track = $("#htrack");
  if (track) {
    var getDist = function () { return Math.max(0, track.scrollWidth - window.innerWidth + 60); };
    var hTween = gsap.to(track, {
      x: function () { return -getDist(); }, ease: "none",
      scrollTrigger: {
        trigger: "#how", start: "top top", end: function () { return "+=" + getDist(); },
        pin: true, scrub: 0.6, anticipatePin: 1, invalidateOnRefresh: true,
        onUpdate: function (self) { var f = $("#hProgressFill"); if (f) f.style.transform = "scaleX(" + self.progress + ")"; }
      }
    });
    $$(".hcard").forEach(function (card) {
      ScrollTrigger.create({
        trigger: card, containerAnimation: hTween, start: "left 72%", end: "right 28%",
        toggleClass: { targets: card, className: "playing" }
      });
    });
  }

  /* Scene 6: sticky attack cards scale/tilt back as the next covers */
  var acards = $$(".acard");
  acards.forEach(function (card, i) {
    if (i === acards.length - 1) return;
    gsap.to(card, {
      scale: 0.92, rotateX: 7, opacity: 0.55, ease: "none",
      scrollTrigger: { trigger: acards[i + 1], start: "top bottom", end: "top 22%", scrub: true }
    });
  });

  /* Scene 7: preview scrub through the scripted timeline */
  gsap.fromTo("#browserFrame", { rotateX: 16, y: 60 }, {
    rotateX: 0, y: 0, ease: "none",
    scrollTrigger: { trigger: "#preview", start: "top 85%", end: "top 30%", scrub: true }
  });
  ScrollTrigger.create({
    trigger: "#preview", start: "top 70%", end: "bottom 30%", scrub: true,
    onUpdate: function (self) { setPreview(self.progress); }
  });

  /* Scene 8: rules parallax + velocity-reactive marquees */
  $$(".rule").forEach(function (rule) {
    gsap.fromTo(rule.querySelector(".num"), { x: -70, opacity: 0.25 }, {
      x: 0, opacity: 1, ease: "none",
      scrollTrigger: { trigger: rule, start: "top 92%", end: "top 45%", scrub: true }
    });
    gsap.from(rule.querySelector("div"), { x: 40, opacity: 0, duration: 0.6, ease: "power2.out", scrollTrigger: { trigger: rule, start: "top 82%" } });
  });
  var velocity = 0;
  ScrollTrigger.create({
    start: 0, end: "max",
    onUpdate: function (self) { velocity = self.getVelocity(); }
  });
  var mqTracks = $$(".mtrack").map(function (el) { return { el: el, dir: parseFloat(el.getAttribute("data-dir") || "1"), off: 0 }; });
  gsap.ticker.add(function () {
    velocity *= 0.92;
    mqTracks.forEach(function (m) {
      var half = m.el.scrollWidth / 2;
      if (!half) return;
      m.off += m.dir * (0.6 + Math.min(6, Math.abs(velocity) / 350));
      m.off = ((m.off % half) + half) % half;
      m.el.style.transform = "translate3d(" + (-m.off) + "px,0,0)";
    });
  });

  /* Scene 9: count-ups */
  $$(".count").forEach(function (el) {
    var target = +el.getAttribute("data-count") || 0;
    var obj = { v: 0 };
    el.textContent = "0";
    gsap.to(obj, {
      v: target, duration: 1.2, ease: "power2.out",
      scrollTrigger: { trigger: el, start: "top 88%", once: true },
      onUpdate: function () { el.textContent = Math.round(obj.v); }
    });
  });

  /* Ambient background darkening per scene (opacity only) */
  [["#how", 0.35], ["#rules", 0.5], ["#numbers", 0.2], ["#team", 0.4]].forEach(function (pair) {
    ScrollTrigger.create({
      trigger: pair[0], start: "top 60%", end: "bottom 40%",
      onEnter: function () { gsap.to("#ambient", { opacity: pair[1], duration: 0.8 }); },
      onEnterBack: function () { gsap.to("#ambient", { opacity: pair[1], duration: 0.8 }); },
      onLeave: function () { gsap.to("#ambient", { opacity: 0, duration: 0.8 }); },
      onLeaveBack: function () { gsap.to("#ambient", { opacity: 0, duration: 0.8 }); }
    });
  });

  /* Dot navigator active state */
  ["#heroScene", "#about", "#how", "#attacks", "#preview", "#rules", "#numbers", "#team"].forEach(function (sel) {
    ScrollTrigger.create({
      trigger: sel, start: "top 55%", end: "bottom 55%",
      onToggle: function (self) { if (self.isActive) setActiveDot(sel); }
    });
  });

  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { ScrollTrigger.refresh(); });
  window.addEventListener("load", function () { ScrollTrigger.refresh(); });
} else {
  /* No GSAP (CDN failure or reduced motion): static, readable, preview loops */
  if (!reduced) fallbackPreview();
  else setPreview(0.2);
  if ("IntersectionObserver" in window) {
    var ioD = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) setActiveDot("#" + e.target.id); });
    }, { threshold: 0.3 });
    ["heroScene", "about", "how", "attacks", "preview", "rules", "numbers", "team"].forEach(function (id) {
      var el = document.getElementById(id); if (el) ioD.observe(el);
    });
  }
  /* progress bar fallback without raw scroll listeners: rAF poll of scrollY */
  (function progressLoop() {
    var h = document.documentElement;
    var pct = h.scrollTop / Math.max(1, h.scrollHeight - h.clientHeight);
    var bar = $("#progress");
    if (bar) bar.style.transform = "scaleX(" + pct + ")";
    requestAnimationFrame(progressLoop);
  })();
}
})();
