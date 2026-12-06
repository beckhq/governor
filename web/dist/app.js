(() => {
  "use strict";

  const SESSION_TOKEN_KEY = "governor_console_token";
  const SESSION_OP_UNLOCKED_KEY = "governor_console_operator_unlocked";

  const state = {
    resources: [],
    pools: [],
    audit: [],
    filter: "",
    token: sessionStorage.getItem(SESSION_TOKEN_KEY) || "",
    operatorUnlocked:
      Boolean(sessionStorage.getItem(SESSION_TOKEN_KEY)) ||
      sessionStorage.getItem(SESSION_OP_UNLOCKED_KEY) === "1",
    sseAbort: null,
    sseRetryMs: 1000,
  };

  const els = {
    markLabel: document.getElementById("governor-state-label"),
    armUL: document.getElementById("arm-ul"),
    armUR: document.getElementById("arm-ur"),
    armLL: document.getElementById("arm-ll"),
    armLR: document.getElementById("arm-lr"),
    collar: document.getElementById("mark-collar"),
    ballL: document.getElementById("ball-l"),
    ballR: document.getElementById("ball-r"),
    streamPill: document.getElementById("stream-pill"),
    banner: document.getElementById("banner"),
    kpiLeases: document.getElementById("kpi-leases"),
    kpiWaiters: document.getElementById("kpi-waiters"),
    kpiPools: document.getElementById("kpi-pools"),
    kpiAlerts: document.getElementById("kpi-alerts"),
    poolsContainer: document.getElementById("pools-container"),
    standaloneContainer: document.getElementById("standalone-container"),
    slotsEmpty: document.getElementById("slots-empty"),
    queuesContainer: document.getElementById("queues-container"),
    queueCountLabel: document.getElementById("queue-count-label"),
    auditContainer: document.getElementById("audit-container"),
    auditCountLabel: document.getElementById("audit-count-label"),
    filterInput: document.getElementById("filter-input"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnOperator: document.getElementById("btn-operator"),
    btnTheme: document.getElementById("btn-theme"),
    modalBackdrop: document.getElementById("modal-backdrop"),
    btnModalClose: document.getElementById("btn-modal-close"),
    btnLockSession: document.getElementById("btn-lock-session"),
    btnUnlockLoopback: document.getElementById("btn-unlock-loopback"),
    tokenForm: document.getElementById("token-form"),
    tokenInput: document.getElementById("token-input"),
  };

  function authHeaders(extra = {}) {
    const h = { ...extra };
    if (state.token) {
      h["Authorization"] = `Bearer ${state.token}`;
    }
    return h;
  }

  function showBanner(msg) {
    if (!msg) {
      els.banner.classList.add("hidden");
      els.banner.textContent = "";
      return;
    }
    els.banner.textContent = msg;
    els.banner.classList.remove("hidden");
  }

  function setStreamState(label, kind) {
    els.streamPill.textContent = label;
    els.streamPill.className = `pill pill-${kind}`;
  }

  // Exact Watt 4-bar linkage geometry: L=23.5, yTop=13.5, rBall=7.2.
  function updateGovernorMark(deg, label) {
    const rad = (deg * Math.PI) / 180;
    const L = 23.5;
    const yTop = 13.5;
    const cx = 32;
    const dx = L * Math.sin(rad);
    const dy = L * Math.cos(rad);
    const xL = cx - dx;
    const xR = cx + dx;
    const yB = yTop + dy;
    const yCollar = Math.min(46.8, yTop + 2 * dy - 2.6);

    const trim = 7.4;
    const ux = Math.sin(rad);
    const uy = Math.cos(rad);

    els.ballL.setAttribute("cx", xL.toFixed(2));
    els.ballL.setAttribute("cy", yB.toFixed(2));
    els.ballR.setAttribute("cx", xR.toFixed(2));
    els.ballR.setAttribute("cy", yB.toFixed(2));
    els.collar.setAttribute("y", yCollar.toFixed(2));

    els.armUL.setAttribute("x1", (cx - 1.11).toFixed(2));
    els.armUL.setAttribute("y1", (yTop + 1.0).toFixed(2));
    els.armUL.setAttribute("x2", (xL + trim * ux).toFixed(2));
    els.armUL.setAttribute("y2", (yB - trim * uy).toFixed(2));

    els.armUR.setAttribute("x1", (cx + 1.11).toFixed(2));
    els.armUR.setAttribute("y1", (yTop + 1.0).toFixed(2));
    els.armUR.setAttribute("x2", (xR - trim * ux).toFixed(2));
    els.armUR.setAttribute("y2", (yB - trim * uy).toFixed(2));

    const yCollarMid = yCollar + 2.6;
    els.armLL.setAttribute("x1", (xL + trim * ux).toFixed(2));
    els.armLL.setAttribute("y1", (yB + trim * uy).toFixed(2));
    els.armLL.setAttribute("x2", (cx - 1.63).toFixed(2));
    els.armLL.setAttribute("y2", yCollarMid.toFixed(2));

    els.armLR.setAttribute("x1", (xR - trim * ux).toFixed(2));
    els.armLR.setAttribute("y1", (yB + trim * uy).toFixed(2));
    els.armLR.setAttribute("x2", (cx + 1.63).toFixed(2));
    els.armLR.setAttribute("y2", yCollarMid.toFixed(2));

    els.markLabel.textContent = `${label} · ${deg}°`;
  }

  function formatDuration(secs) {
    if (secs <= 0) return "0s";
    const s = Math.floor(secs);
    if (s < 60) return `${s}s`;
    if (s < 3600) {
      const m = Math.floor(s / 60);
      const r = s % 60;
      return r ? `${m}m${String(r).padStart(2, "0")}s` : `${m}m`;
    }
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m ? `${h}h${String(m).padStart(2, "0")}m` : `${h}h`;
  }

  function formatTime(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso || "-";
    return d.toISOString().slice(11, 19);
  }

  function statusPillKind(status) {
    switch (status) {
      case "idle":
        return "muted";
      case "held_exclusive":
        return "ok";
      case "held_shared":
        return "info";
      case "reaping":
        return "warn";
      case "dirty":
        return "danger";
      default:
        return "muted";
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function matchesFilter(text) {
    if (!state.filter) return true;
    return text.toLowerCase().includes(state.filter);
  }

  function renderSlotCard(snap) {
    const card = el("article", `slot-card${snap.status === "dirty" ? " is-dirty" : ""}`);

    const head = el("div", "slot-head");
    head.appendChild(el("span", "slot-name mono", snap.resource));

    const right = el("div", "slot-meta-row");
    right.appendChild(el("span", "chip", `#${snap.last_fence}`));
    right.appendChild(el("span", `pill pill-${statusPillKind(snap.status)}`, snap.status));
    head.appendChild(right);
    card.appendChild(head);

    if (snap.description) {
      card.appendChild(el("div", "muted", snap.description));
    }

    const metaEntries = Object.entries(snap.meta || {});
    if (metaEntries.length > 0) {
      const metaRow = el("div", "slot-meta-row");
      for (const [k, v] of metaEntries) {
        metaRow.appendChild(el("span", "chip", `${k}=${v}`));
      }
      card.appendChild(metaRow);
    }

    const nowMs = Date.now();
    for (const lease of snap.active_leases || []) {
      const row = el("div", "lease-row");
      const top = el("div", "lease-meta");
      const ownerSpan = el("span", "mono", lease.owner);
      top.appendChild(ownerSpan);

      const badges = el("div", "slot-meta-row");
      badges.appendChild(el("span", "chip", `${lease.mode} · f${lease.fence}`));
      if (lease.stall_warned) {
        badges.appendChild(el("span", "pill pill-warn", "stalled"));
      }
      top.appendChild(badges);
      row.appendChild(top);

      const grantedMs = Date.parse(lease.granted_at);
      const expiresMs = Date.parse(lease.expires_at);
      const totalMs = Math.max(1000, expiresMs - grantedMs);
      const remMs = Math.max(0, expiresMs - nowMs);
      const pct = Math.max(0, Math.min(100, (remMs / totalMs) * 100));

      const sub = el("div", "lease-meta muted");
      sub.appendChild(el("span", "mono", lease.command || lease.lease_id));
      sub.appendChild(el("span", "mono", `TTL ${formatDuration(remMs / 1000)}`));
      row.appendChild(sub);

      const track = el("div", "ttl-track");
      const fill = el(
        "div",
        `ttl-fill${pct < 15 ? " critical" : pct < 35 ? " low" : ""}`
      );
      fill.style.width = `${pct.toFixed(1)}%`;
      track.appendChild(fill);
      row.appendChild(track);

      if (state.operatorUnlocked) {
        const actions = el("div", "slot-actions");
        const cancelBtn = el("button", "btn btn-danger btn-sm", "Cancel Lease");
        cancelBtn.type = "button";
        cancelBtn.addEventListener("click", () =>
          runRpc({
            op: "cancel_lease",
            resource: snap.resource,
            lease_id: lease.lease_id,
            reason: "cancelled from web console",
          })
        );
        actions.appendChild(cancelBtn);
        row.appendChild(actions);
      }

      card.appendChild(row);
    }

    if (snap.dirty_reason) {
      card.appendChild(el("div", "dirty-note mono", `dirty: ${snap.dirty_reason}`));
      if (state.operatorUnlocked) {
        const actions = el("div", "slot-actions");
        const clearBtn = el("button", "btn btn-primary btn-sm", "Clear Dirty");
        clearBtn.type = "button";
        clearBtn.addEventListener("click", () =>
          runRpc({ op: "clear_dirty", resource: snap.resource })
        );
        actions.appendChild(clearBtn);
        card.appendChild(actions);
      }
    }

    return card;
  }

  function renderAll() {
    const resByName = new Map(state.resources.map((r) => [r.resource, r]));
    const pooledMembers = new Set();

    let totalLeases = 0;
    let totalWaiters = 0;
    let totalAlerts = 0;

    for (const r of state.resources) {
      totalLeases += (r.active_leases || []).length;
      totalWaiters += (r.queue || []).length;
      if (r.status === "dirty") totalAlerts += 1;
      for (const l of r.active_leases || []) {
        if (l.stall_warned) totalAlerts += 1;
      }
    }
    for (const p of state.pools) {
      totalWaiters += (p.queue || []).length;
      for (const m of p.members || []) pooledMembers.add(m);
    }

    els.kpiLeases.textContent = String(totalLeases);
    els.kpiWaiters.textContent = String(totalWaiters);
    els.kpiPools.textContent = `${state.pools.length} / ${state.resources.length}`;
    els.kpiAlerts.textContent = String(totalAlerts);

    if (totalWaiters > 0 || totalAlerts > 0) {
      updateGovernorMark(62, "THROTTLING");
    } else if (totalLeases > 0) {
      updateGovernorMark(48, "ACTIVE");
    } else {
      updateGovernorMark(28, "IDLE");
    }

    // Operator button label
    els.btnOperator.textContent = state.operatorUnlocked
      ? "Operator Unlocked"
      : "Unlock Operator";
    els.btnLockSession.classList.toggle("hidden", !state.operatorUnlocked);

    // Render pools
    els.poolsContainer.innerHTML = "";
    let visibleCount = 0;
    for (const pool of state.pools) {
      const members = (pool.members || [])
        .map((m) => resByName.get(m))
        .filter(Boolean);
      const poolMatches =
        matchesFilter(pool.pool) ||
        members.some(
          (m) =>
            matchesFilter(m.resource) ||
            (m.active_leases || []).some((l) => matchesFilter(l.owner))
        );
      if (!poolMatches) continue;
      visibleCount += 1;

      const box = el("div", "pool-box");
      const head = el("div", "pool-head");
      const title = el("div", "pool-title");
      title.appendChild(el("span", "mono", pool.pool));
      title.appendChild(el("span", "chip", pool.strategy));
      title.appendChild(
        el("span", "chip", `${(pool.members || []).length} members`)
      );
      if ((pool.queue || []).length > 0) {
        title.appendChild(
          el("span", "pill pill-warn", `${pool.queue.length} queued`)
        );
      }
      head.appendChild(title);
      if (pool.description) {
        head.appendChild(el("span", "muted", pool.description));
      }
      box.appendChild(head);

      const grid = el("div", "slot-grid");
      for (const snap of members) {
        grid.appendChild(renderSlotCard(snap));
      }
      box.appendChild(grid);
      els.poolsContainer.appendChild(box);
    }

    // Render standalone resources
    els.standaloneContainer.innerHTML = "";
    for (const snap of state.resources) {
      if (pooledMembers.has(snap.resource)) continue;
      const hit =
        matchesFilter(snap.resource) ||
        (snap.active_leases || []).some((l) => matchesFilter(l.owner));
      if (!hit) continue;
      visibleCount += 1;
      els.standaloneContainer.appendChild(renderSlotCard(snap));
    }

    els.slotsEmpty.classList.toggle("hidden", visibleCount > 0);

    // Render combined waiter queues
    const rows = [];
    for (const p of state.pools) {
      (p.queue || []).forEach((w, idx) =>
        rows.push({ target: p.pool, scope: "pool", pos: idx, waiter: w })
      );
    }
    for (const r of state.resources) {
      (r.queue || []).forEach((w, idx) =>
        rows.push({ target: r.resource, scope: "resource", pos: idx, waiter: w })
      );
    }

    els.queueCountLabel.textContent = `${rows.length} waiting`;
    els.queuesContainer.innerHTML = "";
    if (rows.length === 0) {
      els.queuesContainer.appendChild(
        el("p", "empty", "All queues are empty.")
      );
    } else {
      const table = el("table", "queue-table");
      const thead = document.createElement("thead");
      const hr = document.createElement("tr");
      for (const col of ["Target", "#", "Owner", "Mode", "Prio", "Wait", ""]) {
        hr.appendChild(el("th", "", col));
      }
      thead.appendChild(hr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      const nowMs = Date.now();
      for (const item of rows) {
        const w = item.waiter;
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "mono", item.target));
        tr.appendChild(el("td", "mono", String(item.pos)));
        tr.appendChild(el("td", "mono", w.owner));
        tr.appendChild(el("td", "mono", w.mode));
        tr.appendChild(el("td", "mono", String(w.priority)));
        const waitSecs = Math.max(0, (nowMs - Date.parse(w.enqueued_at)) / 1000);
        tr.appendChild(el("td", "mono muted", formatDuration(waitSecs)));

        const actTd = document.createElement("td");
        if (state.operatorUnlocked) {
          const bumpBtn = el("button", "btn btn-sm", "Bump");
          bumpBtn.type = "button";
          bumpBtn.addEventListener("click", () =>
            runRpc({ op: "queue_bump", resource: item.target, owner: w.owner })
          );
          const cancelBtn = el("button", "btn btn-danger btn-sm", "Cancel");
          cancelBtn.type = "button";
          cancelBtn.style.marginLeft = "4px";
          cancelBtn.addEventListener("click", () =>
            runRpc({ op: "queue_cancel", resource: item.target, owner: w.owner })
          );
          actTd.appendChild(bumpBtn);
          actTd.appendChild(cancelBtn);
        }
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      els.queuesContainer.appendChild(table);
    }

    // Render live audit stream (newest first)
    els.auditCountLabel.textContent = `${state.audit.length} events`;
    els.auditContainer.innerHTML = "";
    if (state.audit.length === 0) {
      els.auditContainer.appendChild(
        el("p", "empty", "No audit events recorded yet.")
      );
    } else {
      const reversed = [...state.audit].reverse();
      for (const ev of reversed) {
        if (
          state.filter &&
          !matchesFilter(`${ev.resource} ${ev.kind} ${ev.owner || ""} ${ev.detail || ""}`)
        ) {
          continue;
        }
        const row = el("div", "audit-row mono");
        row.appendChild(el("span", "muted", formatTime(ev.timestamp)));
        row.appendChild(el("span", "", ev.kind));
        const summary = [
          ev.resource,
          ev.owner ? `owner=${ev.owner}` : "",
          ev.fence ? `f${ev.fence}` : "",
          ev.actor_token_id ? `actor=${ev.actor_token_id}` : "",
          ev.detail || "",
        ]
          .filter(Boolean)
          .join(" · ");
        row.appendChild(el("span", "", summary));
        els.auditContainer.appendChild(row);
      }
    }
  }

  async function fetchSnapshot() {
    try {
      const [statusResp, auditResp] = await Promise.all([
        fetch("/v1/status", { headers: authHeaders() }),
        fetch("/v1/audit?limit=60", { headers: authHeaders() }),
      ]);

      if (statusResp.status === 401 || auditResp.status === 401) {
        setStreamState("Auth Required", "warn");
        showBanner("Authentication required. Unlock session with a bearer token.");
        openModal();
        return false;
      }

      const statusData = await statusResp.json();
      const auditData = await auditResp.json();

      if (statusData.type === "status") {
        state.resources = statusData.resources || [];
        state.pools = statusData.pools || [];
      }
      if (auditData.type === "audit") {
        state.audit = auditData.events || [];
      }
      showBanner("");
      renderAll();
      return true;
    } catch (err) {
      setStreamState("Offline", "danger");
      showBanner(`Unable to reach Governor daemon: ${err.message}`);
      return false;
    }
  }

  async function runRpc(payload) {
    try {
      const resp = await fetch("/v1/rpc", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (data.type === "error") {
        showBanner(`${data.code}: ${data.message}`);
        if (data.code === "unauthorized") openModal();
      } else {
        showBanner("");
      }
      await fetchSnapshot();
    } catch (err) {
      showBanner(`Action failed: ${err.message}`);
    }
  }

  function scheduleEventReconnect(ctrl) {
    if (ctrl.signal.aborted || state.sseAbort !== ctrl) return;
    setStreamState("Reconnecting", "warn");
    const delay = state.sseRetryMs;
    state.sseRetryMs = Math.min(delay * 2, 15000);
    window.setTimeout(() => {
      if (state.sseAbort !== ctrl || ctrl.signal.aborted) return;
      fetchSnapshot().then((ok) => {
        if (state.sseAbort !== ctrl || ctrl.signal.aborted) return;
        if (ok) {
          startEventStream();
        } else {
          scheduleEventReconnect(ctrl);
        }
      });
    }, delay);
  }

  async function startEventStream() {
    if (state.sseAbort) {
      state.sseAbort.abort();
    }
    const ctrl = new AbortController();
    state.sseAbort = ctrl;
    let stableTimer = null;

    try {
      const resp = await fetch("/v1/events", {
        headers: authHeaders({ Accept: "text/event-stream" }),
        signal: ctrl.signal,
      });
      if (resp.status === 401) {
        setStreamState("Auth Required", "warn");
        return;
      }
      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}`);
      }
      setStreamState("Live SSE", "ok");

      // Only reset exponential backoff after the stream stays open stably (>= 5s)
      // or delivers real audit/resync traffic, so HTTP 200 + immediate EOF still backs off.
      stableTimer = window.setTimeout(() => {
        if (!ctrl.signal.aborted && state.sseAbort === ctrl) {
          state.sseRetryMs = 1000;
        }
      }, 5000);

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let sep;
        while ((sep = buf.indexOf("\n\n")) !== -1) {
          const block = buf.slice(0, sep);
          buf = buf.slice(sep + 2);
          if (handleSseEvent(block)) {
            state.sseRetryMs = 1000;
          }
        }
      }

      // Clean EOF (e.g. graceful daemon restart): reconnect with exponential backoff.
      scheduleEventReconnect(ctrl);
    } catch (err) {
      scheduleEventReconnect(ctrl);
    } finally {
      if (stableTimer !== null) {
        window.clearTimeout(stableTimer);
      }
    }
  }

  function handleSseEvent(block) {
    let eventName = "message";
    const dataLines = [];
    for (const rawLine of block.split("\n")) {
      const line = rawLine.replace(/\r$/, "");
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (eventName === "audit" && dataLines.length > 0) {
      try {
        const ev = JSON.parse(dataLines.join("\n"));
        state.audit.push(ev);
        if (state.audit.length > 80) {
          state.audit = state.audit.slice(-80);
        }
        fetchSnapshot();
        return true;
      } catch (_) {}
    } else if (eventName === "resync") {
      fetchSnapshot();
      return true;
    }
    return false;
  }

  function openModal() {
    els.tokenInput.value = "";
    els.modalBackdrop.classList.remove("hidden");
    els.tokenInput.focus();
  }

  function closeModal() {
    els.modalBackdrop.classList.add("hidden");
  }

  // Event bindings
  els.filterInput.addEventListener("input", (e) => {
    state.filter = e.target.value.trim().toLowerCase();
    renderAll();
  });

  els.btnRefresh.addEventListener("click", () => fetchSnapshot());
  els.btnOperator.addEventListener("click", () => openModal());
  els.btnModalClose.addEventListener("click", () => closeModal());
  els.modalBackdrop.addEventListener("click", (e) => {
    if (e.target === els.modalBackdrop) closeModal();
  });

  els.btnLockSession.addEventListener("click", () => {
    state.token = "";
    state.operatorUnlocked = false;
    sessionStorage.removeItem(SESSION_TOKEN_KEY);
    sessionStorage.removeItem(SESSION_OP_UNLOCKED_KEY);
    closeModal();
    renderAll();
    fetchSnapshot().then((ok) => {
      if (ok) startEventStream();
    });
  });

  els.btnUnlockLoopback.addEventListener("click", () => {
    state.operatorUnlocked = true;
    sessionStorage.setItem(SESSION_OP_UNLOCKED_KEY, "1");
    closeModal();
    renderAll();
  });

  els.tokenForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const val = els.tokenInput.value.trim();
    if (!val) return;
    state.token = val;
    state.operatorUnlocked = true;
    sessionStorage.setItem(SESSION_TOKEN_KEY, val);
    sessionStorage.setItem(SESSION_OP_UNLOCKED_KEY, "1");
    els.tokenInput.value = "";
    closeModal();
    fetchSnapshot().then((ok) => {
      if (ok) startEventStream();
    });
  });

  els.btnTheme.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    els.btnTheme.textContent = next === "dark" ? "Light" : "Dark";
  });

  // Tick TTL bars locally every second without extra network traffic.
  window.setInterval(() => {
    if (state.resources.some((r) => (r.active_leases || []).length > 0)) {
      renderAll();
    }
  }, 1000);

  // Initial load
  fetchSnapshot().then((ok) => {
    if (ok) startEventStream();
  });
})();
