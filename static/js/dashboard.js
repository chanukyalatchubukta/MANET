// Live network dashboard: topology rendering and interaction.
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const svg = document.getElementById("topology");
  const $ = (id) => document.getElementById(id);
  const PRIO = ["CRITICAL", "HIGH", "NORMAL", "LOW"];

  let state = null;
  let lastResult = null;
  let routePick = [];
  let selected = null;
  let timer = null;
  let busy = false;
  let showTruth = false;

  // ---------------------------------------------------------------- helpers
  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function el(tag, attrs, parent) {
    const e = document.createElementNS(SVG_NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }

  async function api(url, body) {
    const opts = body === undefined ? {} : {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    };
    const res = await fetch(url, opts);
    if (res.status === 401) { window.location = "/login"; return null; }
    const data = await res.json();
    if (!res.ok) { alert(data.error || "Request failed"); return null; }
    return data;
  }

  const fmt = (v, unit) => (v === null || v === undefined ? "–" : `${Number(v).toFixed(1)}${unit || ""}`);
  const prioClass = (name) => "p" + PRIO.indexOf(name);

  // ----------------------------------------------------------------- render
  function render() {
    if (!state) return;
    const nodes = {};
    state.nodes.forEach((n) => (nodes[n.id] = n));
    svg.innerHTML = "";

    // grid
    const grid = el("g", { class: "grid" }, svg);
    for (let i = 100; i < 1000; i += 100) {
      el("line", { x1: i, y1: 0, x2: i, y2: 1000 }, grid);
      el("line", { x1: 0, y1: i, x2: 1000, y2: i }, grid);
    }

    // hazard zones
    state.hazards.forEach((h) => {
      el("circle", { cx: h.x, cy: h.y, r: h.radius, class: "hazard",
                     "fill-opacity": Math.min(0.35, h.intensity * 0.3) }, svg);
      el("circle", { cx: h.x, cy: h.y, r: 6, class: "epicentre" }, svg);
    });

    // links
    const lg = el("g", {}, svg);
    state.links.forEach((l) => {
      const a = nodes[l.a], b = nodes[l.b];
      el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "link",
                   "stroke-opacity": 0.15 + 0.6 * l.quality }, lg);
    });

    // routes of the last message
    if (lastResult) {
      drawPath(lastResult.backup, "backup-path", nodes);
      drawPath(lastResult.path, lastResult.delivered ? "route-path" : "route-path failed", nodes);
    }

    // nodes
    state.nodes.forEach((n) => {
      const g = el("g", { class: "node", "data-id": n.id, transform: `translate(${n.x},${n.y})` }, svg);
      const rel = n.risk / (state.risk_threshold || 0.6);   // 1.0 = model's decision threshold
      if (n.alive && rel >= 0.5 && n.kind !== "gateway") {
        el("circle", { r: 20 + 6 * Math.min(rel, 1.5), class: "risk-ring",
                       "stroke-opacity": Math.min(1, rel),
                       "stroke-width": rel >= 1 ? 6 : 3 }, g);
      }
      let cls = n.kind;
      if (!n.alive) cls += " dead";
      else if (n.trust_status === "malicious") cls += " isolated";
      else if (n.trust_status === "suspicious") cls += " suspicious";
      if (selected === n.id || routePick.includes(n.id)) cls += " selected";
      if (n.kind === "gateway") {
        el("rect", { x: -17, y: -17, width: 34, height: 34, rx: 5, class: cls }, g);
      } else {
        el("circle", { r: 14, class: cls }, g);
      }
      if (!n.alive) {
        el("path", { d: "M-8,-8L8,8M8,-8L-8,8", class: "xmark" }, g);
      }
      const t = el("text", { y: 5, class: "label" }, g);
      t.textContent = n.id;
      if (showTruth && n.behavior !== "honest") {
        const m = el("text", { x: 12, y: -12, class: "truth" }, g);
        m.textContent = n.behavior === "blackhole" ? "BH" : "GH";
      }
      if (n.kind !== "gateway" && n.alive) {
        el("rect", { x: -14, y: 18, width: 28, height: 4, class: "ebar-bg" }, g);
        el("rect", { x: -14, y: 18, width: 28 * n.energy / 100, height: 4,
                     class: n.energy < 20 ? "ebar low" : "ebar" }, g);
      }
    });

    renderKpis();
    renderEvents();
    renderRecent();
    renderSpark();
    fillSelects(nodes);
    if (selected !== null) inspect(nodes[selected]);
  }

  function drawPath(path, cls, nodes) {
    if (!path || path.length < 2) return;
    const pts = path.filter((id) => nodes[id]).map((id) => `${nodes[id].x},${nodes[id].y}`).join(" ");
    el("polyline", { points: pts, class: cls }, svg);
  }

  function renderKpis() {
    const s = state.summary;
    $("k-time").textContent = `${state.time} s`;
    $("k-alive").textContent = `${state.nodes.filter((n) => n.alive).length} / ${state.nodes.length}`;
    $("k-pdr").textContent = s.generated ? fmt(s.pdr, " %") : "–";
    $("k-cpdr").textContent = s.generated ? fmt(s.critical_pdr, " %") : "–";
    $("k-delay").textContent = s.delivered ? fmt(s.avg_delay, " ms") : "–";
    $("k-cdelay").textContent = s.delivered ? fmt(s.critical_delay, " ms") : "–";
    $("k-rec").textContent = s.route_breaks ? fmt(s.recovery_time, " ms") : "–";
    $("k-pro").textContent = s.proactive_reroutes;
    $("k-queue").textContent = state.queue;
  }

  function renderEvents() {
    $("events").innerHTML = state.events.map((e) =>
      `<li class="ev ${esc(e.kind)}"><span>t=${e.t}</span>${esc(e.text)}</li>`).join("")
      || '<li class="muted">No events yet - press Run.</li>';
  }

  function renderRecent() {
    $("recent").querySelector("tbody").innerHTML = state.recent.map((r) => `
      <tr>
        <td>${r.mid}</td><td>${r.time}</td><td>${r.src} → ${r.dst}</td>
        <td><span class="prio ${prioClass(r.assigned_priority)}">${esc(r.assigned_priority)}</span></td>
        <td class="msg">${esc(r.text)}</td>
        <td>${r.delivered ? '<span class="ok">delivered</span>' : `<span class="bad">${esc(r.reason)}</span>`}</td>
        <td>${r.delay_ms === null ? "–" : r.delay_ms.toFixed(0) + " ms"}</td><td>${r.hops}</td>
      </tr>`).join("");
  }

  function renderSpark() {
    const sp = $("spark");
    sp.innerHTML = "";
    const tl = state.timeline;
    el("line", { x1: 30, y1: 100, x2: 395, y2: 100, class: "axis" }, sp);
    [0, 50, 100].forEach((v) => {
      const y = 100 - v * 0.9;
      el("line", { x1: 30, y1: y, x2: 395, y2: y, class: "gridline" }, sp);
      const t = el("text", { x: 25, y: y + 4, class: "tick" }, sp);
      t.textContent = v + "%";
    });
    if (tl.length < 2) return;
    const x0 = tl[0].t, x1 = tl[tl.length - 1].t;
    const pts = tl.map((r) => `${30 + 365 * (r.t - x0) / Math.max(1, x1 - x0)},${100 - r.pdr * 0.9}`).join(" ");
    el("polyline", { points: pts, class: "spark-line" }, sp);
  }

  function fillSelects(nodes) {
    const alive = state.nodes.filter((n) => n.alive);
    const opts = (cur) => alive.map((n) =>
      `<option value="${n.id}" ${String(n.id) === cur ? "selected" : ""}>${n.id} · ${n.kind}</option>`).join("");
    const src = $("src"), dst = $("dst");
    const cs = src.value, cd = dst.value;
    src.innerHTML = opts(cs || String(alive.find((n) => n.kind !== "gateway")?.id ?? ""));
    dst.innerHTML = opts(cd || String(alive.find((n) => n.kind === "gateway")?.id ?? ""));
  }

  function inspect(n) {
    if (!n) return;
    const box = $("inspect");
    box.classList.remove("muted");
    box.innerHTML = `
      <b>Node ${n.id}</b> · ${esc(n.kind)} · ${n.alive ? "online" : "FAILED (" + esc(n.fail_reason) + ")"}<br>
      Battery <b>${n.energy.toFixed(1)} %</b> · Load <b>${(n.load * 100).toFixed(0)} %</b> ·
      Trust <b>${n.trust.toFixed(2)}</b> (${esc(n.trust_status)}) ·
      Failure risk <b>${(n.risk * 100).toFixed(1)} %</b>
      ${showTruth ? ` · Ground truth: <b>${esc(n.behavior)}</b>` : ""}`;
  }

  function showResult(r) {
    const box = $("result");
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="res-head ${r.delivered ? "ok" : "bad"}">
        ${r.delivered ? "✔ Delivered" : "✖ " + esc(r.reason)}
        <span class="prio ${prioClass(r.assigned_priority)}">${esc(r.assigned_priority)}</span>
      </div>
      <div><b>Route:</b> ${r.path.length ? r.path.join(" → ") : "–"} (${r.hops} hops)</div>
      <div><b>Backup:</b> ${r.backup && r.backup.length ? r.backup.join(" → ") : "none"}</div>
      <div><b>End-to-end delay:</b> ${r.delay_ms === null ? "–" : r.delay_ms + " ms"}
        ${r.recovery_ms ? ` · <b>Recovery:</b> ${r.recovery_ms} ms` : ""}</div>
      <div><b>AES-256-GCM ciphertext:</b><code class="cipher">${esc(r.cipher)}</code></div>
      ${r.delivered ? `<div><b>Decrypted at destination:</b> ${r.decrypted === null
        ? '<span class="bad">integrity check failed</span>'
        : esc(r.decrypted) + ' <span class="ok">(integrity verified)</span>'}</div>` : ""}`;
  }

  // ---------------------------------------------------------------- actions
  async function step(n) {
    if (busy) return;
    busy = true;
    const data = await api("/api/step", { steps: n, traffic: $("auto-traffic").checked });
    busy = false;
    if (data) { state = data; render(); }
  }

  function svgPoint(evt) {
    const pt = svg.createSVGPoint();
    pt.x = evt.clientX; pt.y = evt.clientY;
    return pt.matrixTransform(svg.getScreenCTM().inverse());
  }

  svg.addEventListener("click", async (evt) => {
    const mode = $("click-mode").value;
    const g = evt.target.closest(".node");
    const id = g ? Number(g.dataset.id) : null;
    let data = null;
    if (mode === "disaster") {
      const p = svgPoint(evt);
      data = await api("/api/disaster", { x: p.x, y: p.y, radius: 280, intensity: 0.9 });
    } else if (id === null) {
      return;
    } else if (mode === "toggle") {
      data = await api(`/api/node/${id}/toggle`, {});
    } else if (mode === "attack") {
      showTruth = true;
      data = await api(`/api/node/${id}/attack`, {});
    } else if (mode === "route") {
      routePick = routePick.length >= 2 ? [id] : [...routePick, id];
      if (routePick.length === 2) {
        $("src").value = routePick[0];
        $("dst").value = routePick[1];
      }
      render();
      return;
    } else {
      selected = id;
      render();
      return;
    }
    if (data) { state = data; render(); }
  });

  $("btn-step").onclick = () => step(1);
  $("btn-step10").onclick = () => step(10);
  $("btn-play").onclick = () => {
    if (timer) {
      clearInterval(timer); timer = null;
      $("btn-play").textContent = "▶ Run";
    } else {
      timer = setInterval(() => step(1), 700);
      $("btn-play").textContent = "❚❚ Pause";
    }
  };

  // ground-truth toggle (attackers are unknown to the network itself)
  const truth = document.createElement("label");
  truth.className = "check";
  truth.innerHTML = '<input type="checkbox" id="truth"> Show real attackers';
  document.querySelector(".toolbar").appendChild(truth);
  $("truth").onchange = (e) => { showTruth = e.target.checked; render(); };

  $("send-form").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const data = await api("/api/send", {
      src: $("src").value, dst: $("dst").value, text: $("text").value, priority: $("priority").value,
    });
    if (!data) return;
    lastResult = data.result;
    state = data.state;
    showResult(lastResult);
    render();
  });

  let classifyTimer = null;
  async function detect() {
    const data = await api("/api/classify", { text: $("text").value });
    if (data) {
      const d = $("detected");
      d.textContent = data.name;
      d.className = "prio p" + data.level;
    }
  }
  $("text").addEventListener("input", () => {
    clearTimeout(classifyTimer);
    classifyTimer = setTimeout(detect, 250);
  });
  document.querySelectorAll(".quick .chip").forEach((b) =>
    b.addEventListener("click", () => { $("text").value = b.dataset.text; detect(); }));

  $("reset-form").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const body = Object.fromEntries(new FormData(evt.target).entries());
    const data = await api("/api/reset", body);
    if (data) {
      state = data; lastResult = null; selected = null; routePick = [];
      $("result").classList.add("hidden");
      $("src").innerHTML = ""; $("dst").innerHTML = "";
      render();
    }
  });

  api("/api/state").then((d) => { if (d) { state = d; render(); detect(); } });
})();
