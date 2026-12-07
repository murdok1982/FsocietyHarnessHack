(() => {
  "use strict";
  const state = {
    apiKey: sessionStorage.getItem("fsociety_api_key") || "",
    missions: [],
    engagements: [],
    selected: null,
    timer: null,
  };

  const $ = (id) => document.getElementById(id);

  function showError(message) {
    const box = $("error");
    box.textContent = message || "";
    box.classList.toggle("show", Boolean(message));
  }

  function fmtDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleString();
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function badge(status) {
    return el("span", `badge ${status}`, status || "unknown");
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (state.apiKey) headers.set("Authorization", `Bearer ${state.apiKey}`);
    if (options.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    const response = await fetch(path, { ...options, headers });
    if (response.status === 401) {
      logout();
      throw new Error("API key inválida o sesión expirada");
    }
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const data = await response.json();
        detail = data.detail || detail;
      } catch (_) { /* ignore */ }
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    if (response.status === 204) return null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) return response.json();
    return response.text();
  }

  function setConnected(connected) {
    $("conn-dot").classList.toggle("off", !connected);
    $("conn-label").textContent = connected ? "connected" : "disconnected";
    $("logout-btn").hidden = !connected;
    $("login").hidden = connected;
    $("app").hidden = !connected;
  }

  function logout() {
    state.apiKey = "";
    state.missions = [];
    state.engagements = [];
    state.selected = null;
    sessionStorage.removeItem("fsociety_api_key");
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    setConnected(false);
  }

  async function connect() {
    const key = $("api-key").value.trim();
    if (!key) { showError("Introduce una API key."); return; }
    state.apiKey = key;
    try {
      await loadAll();
      await loadPlatform().catch(() => undefined);
      sessionStorage.setItem("fsociety_api_key", key);
      setConnected(true);
      showError("");
    } catch (error) {
      state.apiKey = "";
      showError(error.message);
      setConnected(false);
    }
  }

  async function loadAll() {
    const [me, scope, missions] = await Promise.all([
      api("/api/v1/users/me"),
      api("/api/v1/scope"),
      api("/api/v1/missions"),
    ]);
    renderIdentity(me);
    renderScope(scope);
    state.missions = missions;
    renderMissions();
    setConnected(true);
  }

  function renderIdentity(me) {
    const box = $("identity");
    box.replaceChildren(
      el("span", "k", "user"), el("span", "", me.username),
      el("span", "k", "role"), el("span", "", me.role),
      el("span", "k", "id"), el("span", "small mono", me.id),
    );
  }

  function renderScope(scope) {
    const box = $("scope");
    box.replaceChildren(
      el("span", "k", "engagement"), el("span", "", scope.engagement),
      el("span", "k", "until"), el("span", "", scope.authorized_until),
      el("span", "k", "signed"), el("span", "", scope.signed ? "yes" : "no"),
      el("span", "k", "targets"), el("span", "small", (scope.targets || []).join(", ")),
    );
  }

  function renderMissions() {
    const body = $("missions-body");
    body.replaceChildren();
    $("missions-empty").hidden = state.missions.length > 0;
    for (const mission of state.missions) {
      const tr = el("tr", "mission");
      tr.addEventListener("click", () => openMission(mission.id));
      tr.append(
        el("td", "mono small", mission.id.slice(0, 8)),
        el("td", "", mission.target),
        el("td", "", mission.mode),
        el("td", "", ""),
        el("td", "small muted", fmtDate(mission.created_at)),
      );
      tr.children[3].appendChild(badge(mission.status));
      body.appendChild(tr);
    }
  }

  async function createMission(event) {
    event.preventDefault();
    showError("");
    const payload = {
      target: $("target").value.trim(),
      mode: $("mode").value,
      attack_profile: $("profile").value.trim() || "full_kill_chain",
      ports: $("ports").value.trim() || "top-1000",
    };
    try {
      const mission = await api("/api/v1/missions", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.missions.unshift(mission);
      renderMissions();
      await openMission(mission.id);
      startPolling();
    } catch (error) {
      showError(error.message);
    }
  }

  async function openMission(id) {
    showError("");
    try {
      const [mission, events] = await Promise.all([
        api(`/api/v1/missions/${id}`),
        api(`/api/v1/missions/${id}/events`),
      ]);
      state.selected = mission;
      renderDetail(mission, events);
      startPolling();
    } catch (error) {
      showError(error.message);
    }
  }

  function renderDetail(mission, events) {
    const detail = $("detail");
    detail.hidden = false;
    $("detail-title").textContent = `// mission ${mission.id.slice(0, 8)}`;
    const meta = $("detail-meta");
    meta.replaceChildren(
      el("span", "k", "target"), el("span", "", mission.target),
      el("span", "k", "mode"), el("span", "", mission.mode),
      el("span", "k", "status"), el("span", "", ""),
      el("span", "k", "created"), el("span", "", fmtDate(mission.created_at)),
      el("span", "k", "updated"), el("span", "", fmtDate(mission.updated_at)),
      el("span", "k", "report"), el("span", "small mono", mission.report_path || "—"),
    );
    meta.children[5].appendChild(badge(mission.status));

    const eventsBox = $("events");
    eventsBox.replaceChildren();
    if (!events.length) {
      eventsBox.appendChild(el("div", "empty", "sin eventos todavía"));
    }
    for (const event of events) {
      const node = el("div", "event");
      node.append(
        el("span", "topic", event.topic),
        el("span", "meta", `${event.source} · ${event.type} · ${fmtDate(event.timestamp)}`),
      );
      const payload = el("pre", "", JSON.stringify(event.payload, null, 2));
      if (payload.textContent.length > 1800) {
        payload.textContent = payload.textContent.slice(0, 1800) + "\n…";
      }
      node.appendChild(payload);
      eventsBox.appendChild(node);
    }
    eventsBox.scrollTop = eventsBox.scrollHeight;
    $("cancel-btn").disabled = !["queued", "running"].includes(mission.status);
  }

  function startPolling() {
    if (state.timer) return;
    state.timer = setInterval(async () => {
      const active = state.missions.some((m) => ["queued", "running"].includes(m.status));
      if (!active && !state.selected) return;
      try {
        const missions = await api("/api/v1/missions");
        state.missions = missions;
        renderMissions();
        if (state.selected) {
          const current = missions.find((m) => m.id === state.selected.id);
          if (current) {
            const events = await api(`/api/v1/missions/${current.id}/events`);
            state.selected = current;
            renderDetail(current, events);
          }
        }
      } catch (error) {
        showError(error.message);
      }
    }, 2000);
  }

  async function viewReport() {
    if (!state.selected) return;
    try {
      const text = await api(`/api/v1/missions/${state.selected.id}/report`);
      $("report-content").textContent = text;
      $("report-box").hidden = false;
    } catch (error) {
      showError(error.message);
    }
  }

  async function cancelMission() {
    if (!state.selected) return;
    if (!confirm("¿Cancelar esta misión?")) return;
    try {
      const mission = await api(`/api/v1/missions/${state.selected.id}/cancel`, { method: "POST" });
      state.selected = mission;
      renderMissions();
      await openMission(mission.id);
    } catch (error) {
      showError(error.message);
    }
  }


  function showView(name) {
    for (const view of ["missions", "platform", "intelligence"]) {
      $(view + "-view").hidden = view !== name;
    }
    for (const button of document.querySelectorAll(".tab")) {
      const active = button.dataset.view === name;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    }
    if (name === "platform") loadPlatform().catch((error) => showError(error.message));
  }

  async function loadIntel(kind) {
    const title = $("intel-title");
    const output = $("intel-output");
    const state = $("intel-state");
    const engagement = $("intel-engagement").value.trim();
    const needsEngagement = ["attack-surface", "cti", "osint", "vuln", "simulation", "memory", "report"].includes(kind);
    if (needsEngagement && !engagement) {
      showError("Introduce un engagement id para este workbench.");
      return;
    }
    const paths = {
      "attack-surface": `/api/v2/engagements/${encodeURIComponent(engagement)}/attack-surface`,
      cti: `/api/v2/engagements/${encodeURIComponent(engagement)}/cti`,
      osint: `/api/v2/engagements/${encodeURIComponent(engagement)}/osint`,
      vuln: `/api/v2/engagements/${encodeURIComponent(engagement)}/vulnerabilities`,
      simulation: `/api/v2/engagements/${encodeURIComponent(engagement)}/simulation`,
      memory: `/api/v2/engagements/${encodeURIComponent(engagement)}/memory`,
      report: `/api/v2/engagements/${encodeURIComponent(engagement)}/reports`,
      mitre: "/api/v2/mitre/coverage",
      evaluation: "/api/v2/evaluation",
      agents: "/api/v2/agents",
      policy: "/api/v2/policy/decisions",
      settings: "/api/v2/settings",
      metrics: "/api/v2/metrics",
    };
    title.textContent = `// ${kind}`;
    state.textContent = "loading";
    output.textContent = "";
    try {
      let data;
      if (kind === "osint") {
        const target = $("intel-target").value.trim();
        if (!target) throw new Error("Introduce un target autorizado.");
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({ target }),
        });
      } else if (kind === "simulation") {
        const techniques = $("intel-techniques").value.split(",").map((v) => v.trim()).filter(Boolean);
        if (!techniques.length) throw new Error("Introduce al menos una técnica ATT&CK.");
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({ techniques, detections: [] }),
        });
      } else if (kind === "report") {
        const asset = $("intel-report-asset").value.trim();
        const finding = $("intel-report-finding").value.trim();
        if (!asset || !finding) throw new Error("Introduce asset y título del hallazgo.");
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({
            title: $("intel-report-title").value.trim() || "Technical assessment",
            format: $("intel-report-format").value,
            findings: [{
              finding_id: "manual-1",
              asset,
              title: finding,
              description: "Manually recorded finding; attach evidence before validation.",
              severity: $("intel-report-severity").value,
              state: "observed",
              confidence: 0.5,
              source: "operator",
              evidence_ids: [],
            }],
          }),
        });
      } else if (kind === "mitre") {
        let catalog;
        try { catalog = JSON.parse($("intel-mitre").value || "{}"); }
        catch (_) { throw new Error("Catálogo MITRE no es JSON válido."); }
        const techniques = $("intel-techniques").value.split(",").map((v) => v.trim()).filter(Boolean);
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({ catalog, techniques }),
        });
      } else if (kind === "evaluation") {
        let cases;
        try { cases = JSON.parse($("intel-eval").value || "[]"); }
        catch (_) { throw new Error("Casos de evaluación no son JSON válido."); }
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({ cases }),
        });
      } else if (kind === "memory") {
        const q = $("intel-memory").value.trim();
        if (!q) throw new Error("Introduce una consulta de memoria.");
        data = await api(`${paths[kind]}?q=${encodeURIComponent(q)}`);
      } else if (kind === "vuln") {
        const product = $("intel-product").value.trim();
        const version = $("intel-version").value.trim();
        if (!product || !version) throw new Error("Introduce producto y versión.");
        data = await api(paths[kind], {
          method: "POST",
          body: JSON.stringify({ product, version }),
        });
      } else {
        data = await api(paths[kind]);
      }
      output.textContent = JSON.stringify(data, null, 2);
      state.textContent = Array.isArray(data) && data.length === 0 ? "empty" : "ok";
      showError("");
    } catch (error) {
      state.textContent = "error";
      output.textContent = error.message;
      showError(error.message);
    }
  }

  function renderTenant(me) {
    const box = $("tenant-meta");
    box.replaceChildren(
      el("span", "k", "tenant"), el("span", "", me.tenant_id || "default"),
      el("span", "k", "role"), el("span", "", me.role),
      el("span", "k", "user"), el("span", "", me.username),
    );
  }

  async function loadPlatform() {
    const me = await api("/api/v1/users/me");
    renderTenant(me);
    let health;
    try {
      health = await api("/api/v2/health");
    } catch (error) {
      $("platform-health").replaceChildren(el("span", "k", "status"), el("span", "", "v2 no configurada"));
      $("engagements-empty").hidden = false;
      $("engagements-empty").textContent = "API v2 no configurada: define FSOCIETY_AUTHORIZATION_SECRET";
      return;
    }
    $("platform-health").replaceChildren(
      el("span", "k", "environment"), el("span", "", health.environment),
      el("span", "k", "events"), el("span", "", String(health.events)),
      el("span", "k", "event chain"), el("span", "", health.event_chain_valid ? "valid" : "INVALID"),
      el("span", "k", "evidence"), el("span", "", String(health.evidence)),
      el("span", "k", "audit chain"), el("span", "", health.audit_chain_valid ? "valid" : "INVALID"),
      el("span", "k", "dead letters"), el("span", "", String(health.dead_letters)),
    );
    const engagements = await api("/api/v2/engagements");
    state.engagements = engagements;
    renderEngagements();
  }

  function renderEngagements() {
    const body = $("engagements-body");
    body.replaceChildren();
    const engagements = state.engagements || [];
    $("engagements-empty").hidden = engagements.length > 0;
    for (const doc of engagements) {
      const tr = el("tr");
      tr.addEventListener("click", () => openEngagement(doc.engagement_id).catch((e) => showError(e.message)));
      tr.append(
        el("td", "mono small", doc.engagement_id),
        el("td", "small", doc.tenant_id),
        el("td", "small muted", fmtDate(doc.expires_at)),
        el("td", "small", (doc.operations || []).join(", ")),
      );
      body.appendChild(tr);
    }
  }

  async function openEngagement(id) {
    const engagements = state.engagements || [];
    const doc = engagements.find((item) => item.engagement_id === id);
    if (!doc) return;
    const [events, evidence] = await Promise.all([
      api(`/api/v2/engagements/${encodeURIComponent(id)}/events`),
      api(`/api/v2/engagements/${encodeURIComponent(id)}/evidence`),
    ]);
    $("platform-detail").hidden = false;
    const meta = $("engagement-meta");
    meta.replaceChildren(
      el("span", "k", "document"), el("span", "small mono", doc.doc_id),
      el("span", "k", "tenant"), el("span", "", doc.tenant_id),
      el("span", "k", "expires"), el("span", "", fmtDate(doc.expires_at)),
      el("span", "k", "targets"), el("span", "small", (doc.targets || []).map((target) => target.value).join(", ")),
      el("span", "k", "ports"), el("span", "small", (doc.allowed_ports || []).join(", ")),
      el("span", "k", "digest"), el("span", "small mono", doc.digest.slice(0, 24) + "…"),
    );
    const eventBox = $("platform-events");
    eventBox.replaceChildren();
    if (!events.length) eventBox.appendChild(el("div", "empty", "sin eventos durables"));
    for (const event of events) {
      const node = el("div", "event");
      node.append(
        el("span", "topic", event.event_type),
        el("span", "meta", `${event.source} · ${fmtDate(event.timestamp_utc)}`),
      );
      const payload = el("pre", "", JSON.stringify(event.payload, null, 2));
      if (payload.textContent.length > 1400) payload.textContent = payload.textContent.slice(0, 1400) + "\n…";
      node.appendChild(payload);
      eventBox.appendChild(node);
    }
    const evidenceBox = $("platform-evidence");
    evidenceBox.replaceChildren();
    if (!evidence.length) evidenceBox.appendChild(el("div", "empty", "sin evidencia registrada"));
    for (const item of evidence) {
      const node = el("div", "event");
      node.append(
        el("span", "topic", item.kind),
        el("span", "meta", `${item.source} · ${item.state}`),
      );
      const pre = el("pre", "", `sha256: ${item.sha256}\nsize: ${item.size}\nmethod: ${item.collection_method}`);
      node.appendChild(pre);
      evidenceBox.appendChild(node);
    }
  }

  async function createEngagement(event) {
    event.preventDefault();
    showError("");
    const payload = {
      engagement_id: $("engagement-id").value.trim(),
      targets: $("engagement-targets").value.split(",").map((v) => v.trim()).filter(Boolean),
      operations: $("engagement-operations").value.split(",").map((v) => v.trim()).filter(Boolean),
      hours: Number($("engagement-hours").value || 24),
    };
    try {
      await api("/api/v2/engagements", { method: "POST", body: JSON.stringify(payload) });
      await loadPlatform();
      showView("platform");
    } catch (error) {
      showError(error.message);
    }
  }

  for (const button of document.querySelectorAll(".tab")) {
    button.addEventListener("click", () => showView(button.dataset.view));
  }
  $("platform-refresh").addEventListener("click", () => loadPlatform().catch((e) => showError(e.message)));
  $("engagement-form").addEventListener("submit", createEngagement);
  for (const button of document.querySelectorAll("[data-intel]")) {
    button.addEventListener("click", () => loadIntel(button.dataset.intel));
  }
  $("connect-btn").addEventListener("click", connect);
  $("api-key").addEventListener("keydown", (event) => { if (event.key === "Enter") connect(); });
  $("logout-btn").addEventListener("click", logout);
  $("mission-form").addEventListener("submit", createMission);
  $("refresh-btn").addEventListener("click", () => loadAll().catch((e) => showError(e.message)));
  $("report-btn").addEventListener("click", viewReport);
  $("cancel-btn").addEventListener("click", cancelMission);

  if (state.apiKey) {
    loadAll().then(() => { setConnected(true); return loadPlatform().catch(() => undefined); }).catch(() => logout());
  } else {
    setConnected(false);
  }
})();
