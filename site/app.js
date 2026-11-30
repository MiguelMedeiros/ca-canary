(() => {
  "use strict";
  const REFRESH_MS = 5 * 60 * 1000;
  const RUN_HOUR_UTC = 13;
  const $ = (id) => document.getElementById(id);
  const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-US"));
  const pc = (a, b) => (b ? (100 * a) / b : 0);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const NS = "http://www.w3.org/2000/svg";

  async function getJSON(path) {
    const r = await fetch(path + "?t=" + Date.now(), { cache: "no-store" });
    if (!r.ok) throw new Error(path + " HTTP " + r.status);
    return r.json();
  }

  function rel(d) {
    const s = (Date.now() - d.getTime()) / 1000;
    const a = Math.abs(s);
    const u = a < 3600 ? [Math.round(a / 60), "min"] : a < 172800 ? [Math.round(a / 3600), "h"] : [Math.round(a / 86400), "days"];
    return s >= 0 ? `${u[0]} ${u[1]} ago` : `in ${u[0]} ${u[1]}`;
  }
  const when = (d) => d.toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });

  function nextRun() {
    const n = new Date();
    const t = new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate(), RUN_HOUR_UTC, 0));
    if (t <= n) t.setUTCDate(t.getUTCDate() + 1);
    return t;
  }

  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  // ---------------------------------------------------------------- status
  function renderStatus(L, run) {
    const box = $("status");
    box.classList.remove("loading", "alert");
    const alerts = L.recent_alerts || [];
    if (L.status === "alert") {
      box.classList.add("alert");
      $("status-title").textContent = "Alert: the cat may be on the roof";
      $("status-sub").textContent = `${alerts.length} rule${alerts.length > 1 ? "s" : ""} fired in the last ${L.thresholds.window_days} days. Look closely before panicking: see the alert log below.`;
      $("status-alerts").innerHTML = alerts.map((a) => `<li><b>(${a.rule}) ${esc(a.title)}</b> · ${esc(a.date)}</li>`).join("");
    } else {
      $("status-title").textContent = "All quiet: the cat is off the roof";
      const pq = L.post_quantum ? `${fmt(L.post_quantum)} post-quantum CA certificate(s)` : "no post-quantum CA certificates yet";
      $("status-sub").textContent = `No alert rule fired in the last ${L.thresholds.window_days} days across ${fmt(L.total)} public CA certificates; ${pq}.`;
      $("status-alerts").innerHTML = "";
    }
    const checked = run && run.checked_at ? new Date(run.checked_at) : new Date(L.date + "T" + String(RUN_HOUR_UTC).padStart(2, "0") + ":00:00Z");
    $("last-check").textContent = `${when(checked)} (${rel(checked)})`;
    $("last-check").title = "Data date " + L.date;
    const nx = nextRun();
    $("next-check").textContent = `${when(nx)} (${rel(nx)})`;
    $("refreshed").textContent = new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  }

  function renderCards(L) {
    const all = L.by_key, act = L.active_by_key;
    const tAll = Object.values(all).reduce((a, b) => a + b, 0);
    const tAct = Object.values(act).reduce((a, b) => a + b, 0);
    const leaf = L.leaf ? L.leaf.key : null;
    const card = (n, l, s, cls = "") => `<div class="card ${cls}"><div class="n">${n}</div><div class="l">${l}</div>${s ? `<div class="s">${s}</div>` : ""}</div>`;
    $("cards").innerHTML =
      card(fmt(L.total), "public CA certificates", `${fmt(L.roots)} roots · ${fmt(L.intermediates)} intermediates`) +
      card(`${pc(all.RSA || 0, tAll).toFixed(0)}% / ${pc(all.EC || 0, tAll).toFixed(0)}%`, "RSA / ECC, all CA certs", `active: ${pc(act.RSA || 0, tAct).toFixed(0)}% / ${pc(act.EC || 0, tAct).toFixed(0)}%`) +
      card(leaf ? `${pc(leaf.EC || 0, L.leaf.n).toFixed(0)}%` : "n/a", "ECC in certificates issued now", leaf ? `CT sample of ${fmt(L.leaf.n)} (crt.sh)` : "crt.sh sample unavailable today") +
      card(fmt(L.post_quantum), "post-quantum CA certificates", L.post_quantum ? "migration has started" : "ML-DSA / SLH-DSA / composite: none yet", "pq");
  }

  // ---------------------------------------------------------------- per-year bars
  function renderYears(L) {
    const ys = L.years.filter((y) => y.year >= 2000);
    const W = Math.max(300, Math.round($("years").clientWidth) || 760), H = W < 600 ? 240 : 300, m = { l: 40, r: 16, t: 22, b: 26 };
    const max = Math.max(...ys.map((y) => y.RSA + y.EC + y.other));
    const step = Math.pow(10, Math.floor(Math.log10(max))) / (max / Math.pow(10, Math.floor(Math.log10(max))) > 5 ? 1 : 2);
    const top = Math.ceil(max / step) * step;
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "New CA certificates per year, RSA vs ECC" });
    const ih = H - m.t - m.b, iw = W - m.l - m.r, bw = iw / ys.length;
    const y = (v) => m.t + ih - (v / top) * ih;
    for (let v = 0; v <= top; v += step) {
      el("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), stroke: "#262a37" }, svg);
      el("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end" }, svg).textContent = fmt(v);
    }
    const narrow = W < 600;
    ys.forEach((d, i) => {
      const x = m.l + i * bw + bw * 0.12, w = bw * 0.76;
      let base = 0;
      [["RSA", "#e07a5f"], ["EC", "#3d9be9"], ["other", "#b07cf0"]].forEach(([k, c]) => {
        if (!d[k]) return;
        const r = el("rect", { x, width: w, y: y(base + d[k]), height: y(base) - y(base + d[k]), fill: c, rx: 1.5 }, svg);
        el("title", {}, r).textContent = `${d.year}: ${k === "EC" ? "ECC" : k} ${fmt(d[k])}`;
        base += d[k];
      });
      const tot = d.RSA + d.EC;
      if (tot >= 150 && d.year >= 2012 && (!narrow || d.year % 4 === 2)) {
        el("text", { x: x + w / 2, y: y(base) - 5, "text-anchor": "middle", style: "fill:#3d9be9;font-weight:600" }, svg).textContent = Math.round(pc(d.EC, tot)) + "%";
      }
      if (d.year % (narrow ? 5 : 2) === 0) el("text", { x: x + w / 2, y: H - 8, "text-anchor": "middle" }, svg).textContent = d.year;
    });
    const box = $("years");
    box.replaceChildren(svg);
  }

  // ---------------------------------------------------------------- share bars
  function shareBar(label, d, note) {
    const t = Object.values(d || {}).reduce((a, b) => a + b, 0);
    if (!t) return `<div class="share"><div class="t"><span>${label}</span><span>unavailable</span></div></div>`;
    const r = pc(d.RSA || 0, t), e = pc(d.EC || 0, t), o = 100 - r - e;
    return `<div class="share"><div class="t"><span>${label}</span><span>${note}</span></div>
      <div class="bar"><div class="r" style="width:${r}%">RSA ${r.toFixed(0)}%</div>${o > 0.05 ? `<div class="o" style="width:${Math.max(o, 1)}%" title="other ${o.toFixed(2)}%"></div>` : ""}<div class="e" style="width:${e}%">${e >= 9 ? "ECC " : ""}${e.toFixed(0)}%</div></div></div>`;
  }
  function renderShares(L) {
    $("shares").innerHTML =
      shareBar("All CA certificates (CCADB)", L.by_key, fmt(L.total) + " certs") +
      shareBar("Active CA certificates (not expired or revoked)", L.active_by_key, fmt(Object.values(L.active_by_key).reduce((a, b) => a + b, 0)) + " certs") +
      shareBar("Certificates being issued now (CT sample)", L.leaf && L.leaf.key, L.leaf ? fmt(L.leaf.n) + " recent" : "");
  }

  function renderIssuers(L) {
    if (!L.leaf || !L.leaf.orgs) { $("issuers").innerHTML = '<p class="empty">The crt.sh sample was not available in the last run.</p>'; return; }
    const orgs = Object.entries(L.leaf.orgs).sort((a, b) => sum(b[1]) - sum(a[1]));
    const max = Math.max(...orgs.map((o) => sum(o[1])));
    $("issuers").innerHTML = '<div class="iss">' + orgs.map(([o, d]) => {
      const t = sum(d);
      return `<div class="name" title="${esc(o)}">${esc(o)}</div>
        <div class="track" style="width:${Math.max(4, (100 * t) / max)}%"><div style="background:#e07a5f;width:${pc(d.RSA || 0, t)}%"></div><div style="background:#3d9be9;width:${pc(d.EC || 0, t)}%"></div></div>
        <div class="pc">${fmt(t)} · ${Math.round(pc(d.EC || 0, t))}% ECC</div>`;
    }).join("") + "</div>";
  }
  const sum = (d) => Object.values(d).reduce((a, b) => a + b, 0);

  function renderWindow(L) {
    const w = L.window, T = L.thresholds;
    document.querySelectorAll(".wdays").forEach((e) => (e.textContent = w.days));
    document.querySelectorAll(".bdays").forEach((e) => (e.textContent = w.baseline_days));
    const nW = sum(w.new), nB = sum(w.baseline);
    const p = (v) => (v == null ? "–" : v.toFixed(0) + "%");
    $("window").innerHTML = `<table class="kv">
      <tr><td>New CA certs, last ${w.days} days</td><td>${fmt(nW)} (ECC ${p(w.new_ec_pct)})</td></tr>
      <tr><td>New CA certs, previous ${w.baseline_days} days</td><td>${fmt(nB)} (ECC ${p(w.baseline_ec_pct)})</td></tr>
      <tr><td>Owners that switched key family</td><td>${w.owner_switches.length} of ${T.owner_switch_n} needed</td></tr>
      <tr><td>Share moves passing all gates</td><td>${w.share_shifts.length ? w.share_shifts.map((s) => `${s.family} ${s.baseline_pct}%→${s.window_pct}%`).join(", ") : "none"}</td></tr>
      <tr><td>Non RSA/ECC algorithms seen</td><td>${Object.keys(L.exotic).length ? Object.entries(L.exotic).map(([k, v]) => `${esc(k)} ×${v}`).join(", ") : "none"}</td></tr>
      <tr><td>CCADB source</td><td>${L.source.ccadb_ok ? "ok" : `failing (${L.source.fail_count} runs)`}</td></tr>
      <tr><td>crt.sh source</td><td>${L.source.crtsh_ok ? "ok" : "unavailable (optional)"}</td></tr>
    </table>`;
  }

  // ---------------------------------------------------------------- trend
  function renderTrend(H) {
    const pts = H.map((h) => ({
      d: h.date,
      all: pc(h.EC, h.RSA + h.EC + (h.other || 0)),
      act: pc(h.active_EC, h.active_RSA + h.active_EC),
      leaf: h.leaf_EC != null ? pc(h.leaf_EC, h.leaf_RSA + h.leaf_EC) : null,
    }));
    const W = Math.max(300, Math.round($("trend").clientWidth) || 760), H2 = W < 600 ? 180 : 220, m = { l: 40, r: 12, t: 14, b: 26 };
    const svg = el("svg", { viewBox: `0 0 ${W} ${H2}`, role: "img", "aria-label": "Daily ECC share trend" });
    const ih = H2 - m.t - m.b, iw = W - m.l - m.r;
    const y = (v) => m.t + ih - (v / 100) * ih;
    const n = pts.length;
    const x = (i) => (n === 1 ? m.l + iw / 2 : m.l + (i / (n - 1)) * iw);
    for (let v = 0; v <= 100; v += 25) {
      el("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v), stroke: "#262a37" }, svg);
      el("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end" }, svg).textContent = v + "%";
    }
    [["all", "#3d9be9"], ["act", "#7fd4c1"], ["leaf", "#f2c14e"]].forEach(([k, c]) => {
      const p = pts.map((q, i) => (q[k] == null ? null : [x(i), y(q[k])])).filter(Boolean);
      if (p.length > 1) el("polyline", { points: p.map((q) => q.join(",")).join(" "), fill: "none", stroke: c, "stroke-width": 2.2, "stroke-linejoin": "round" }, svg);
      if (p.length <= 40) p.forEach((q, i) => {
        const dot = el("circle", { cx: q[0], cy: q[1], r: 4, fill: c }, svg);
        el("title", {}, dot).textContent = `${pts[i].d}: ${pts[i][k].toFixed(1)}%`;
      });
      const last = pts[n - 1][k];
      if (last != null) el("text", { x: Math.min(x(n - 1) + 8, W - 40), y: y(last) - 7, style: `fill:${c};font-weight:600` }, svg).textContent = last.toFixed(0) + "%";
    });
    const lab = n <= 8 ? pts.map((_, i) => i) : [0, Math.floor(n / 2), n - 1];
    lab.forEach((i) => (el("text", { x: x(i), y: H2 - 8, "text-anchor": n === 1 ? "middle" : i === 0 ? "start" : i === n - 1 ? "end" : "middle" }, svg).textContent = pts[i].d));
    $("trend").replaceChildren(svg);
    if (n < 3) {
      const p = document.createElement("p");
      p.className = "hint";
      p.style.margin = "8px 0 0";
      p.textContent = `${n} daily check${n > 1 ? "s" : ""} so far; the line fills in as the watcher runs each day.`;
      $("trend").appendChild(p);
    }
  }

  // ---------------------------------------------------------------- rules + log
  function renderRules(L) {
    const T = L.thresholds, w = L.window;
    const pqOk = !Object.keys(L.exotic).length;
    const fired = (r) => (L.recent_alerts || []).some((a) => a.rule === r);
    const pill = (r, ok) => `<span class="pill ${ok && !fired(r) ? "ok" : "bad"}">${ok && !fired(r) ? "quiet" : "fired"}</span>`;
    const rules = [
      ["a", "First post-quantum or other non-RSA/ECC CA certificate", `Any new CA certificate whose key or signature is not RSA or ECDSA (ML-DSA, SLH-DSA, ML-KEM, composite, Ed25519, GOST…), or a new key type in the CT sample.`, `Fires on the very first one. Today: ${Object.keys(L.exotic).length ? Object.keys(L.exotic).join(", ") : "none seen"}.`, pqOk],
      ["b", "Many CA owners switch key family at once", `At least ${T.owner_switch_n} different CA owners, each with ≥${T.min_owner_history} certificates in the previous ${Math.round(T.dominant_lookback_days / 365)} years, issue most of their new CA certificates in the last ${T.window_days} days with a different key family than the one they used to use.`, `Today: ${w.owner_switches.length} owner(s) switched.`, w.owner_switches.length < T.owner_switch_n],
      ["c", "Sudden RSA/ECC share jump", `The RSA or ECC share of CA certificates added in the last ${T.window_days} days moves more than ${T.share_shift_pp} percentage points versus the previous ${T.baseline_days} days, the move is statistically strong (binomial z ≥ ${T.min_shift_z}), and the growing family comes from ≥${T.min_shift_owners} distinct owners (one CA dumping a batch does not count).`, `Needs ≥${T.min_window_certs} new certs in the window and ≥${T.min_baseline_certs} in the baseline. Re-alerts are suppressed for ${T.cooldown_days} days unless it gets worse.`, !w.share_shifts.length],
      ["d", "The watcher goes blind", `The CCADB source fails ${T.fail_alert_after} runs in a row (then every 7 more). crt.sh is optional and never alerts by failing.`, `Today: ${L.source.fail_count} consecutive failure(s).`, L.source.fail_count < T.fail_alert_after],
    ];
    $("rules").innerHTML = rules.map(([k, t, d, s, ok]) => `<li data-k="${k}"><b>${esc(t)} ${pill(k, ok)}</b>${esc(d)}<small>${esc(s)}</small></li>`).join("");
  }

  function renderLog(A) {
    if (!A.length) { $("log").innerHTML = '<p class="empty">No alerts so far. The log starts on the first daily run (30 Nov 2026).</p>'; return; }
    $("log").innerHTML = A.slice().reverse().map((a) => `<div class="entry"><div class="d">${esc(a.date)} · rule (${esc(a.rule)})</div><b>${esc(a.title)}</b>
      <div class="x">${esc(a.text)}${(a.details || []).map((d) => "<br>· " + esc(d)).join("")}</div></div>`).join("");
  }

  // ---------------------------------------------------------------- main
  let lastData = null;
  async function load() {
    try {
      const [L, H, A, run] = await Promise.all([
        getJSON("data/latest.json"), getJSON("data/history.json"), getJSON("data/alerts.json"),
        getJSON("data/run.json").catch(() => null),
      ]);
      lastData = { L, H, A, run };
      draw();
    } catch (e) {
      if (!lastData) {
        $("status-title").textContent = "Could not load data";
        $("status-sub").textContent = String(e.message || e);
      }
    }
  }
  function draw() {
    if (!lastData) return;
    const { L, H, A, run } = lastData;
    renderStatus(L, run); renderCards(L); renderYears(L); renderShares(L); renderIssuers(L);
    renderWindow(L); renderTrend(H); renderRules(L); renderLog(A);
  }
  let rt;
  addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(draw, 200); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) load(); });
  load();
  setInterval(load, REFRESH_MS);
})();
