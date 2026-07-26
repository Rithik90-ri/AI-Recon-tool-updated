(() => {
  const targetInput = document.getElementById("target-input");
  const scanBtn = document.getElementById("scan-btn");
  const terminal = document.getElementById("terminal");
  const statusDot = document.getElementById("status-dot");
  const statusText = document.getElementById("status-text");
  const resultsGrid = document.getElementById("results-grid");
  const summaryPanel = document.getElementById("summary-panel");
  const summaryNarrative = document.getElementById("summary-narrative");
  const findingsList = document.getElementById("findings-list");
  const riskBadges = document.getElementById("risk-badges");
  const riskGauge = document.getElementById("risk-gauge");
  const overallRiskTag = document.getElementById("overall-risk-tag");
  const exportBtn = document.getElementById("export-btn");

  let lastReport = null;
  let ws = null;

  // ---- Icons (inline SVG, inherit color via currentColor) ----
  const ICONS = {
    subdomains: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M5 8v3a2 2 0 0 0 2 2h3M19 8v3a2 2 0 0 1-2 2h-3M12 13v3"/></svg>`,
    ports: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 2v4M15 2v4M6 10h12v4a6 6 0 0 1-12 0v-4Z"/><path d="M12 18v4"/></svg>`,
    tech: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="10" height="10" rx="1"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9 17 7M7 17l-2.1 2.1"/></svg>`,
    headers: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 8.7 8 11 4.6-2.3 8-6 8-11V5l-8-3Z"/></svg>`,
    tls: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>`,
  };

  function wsUrl() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${location.host}/ws/scan`;
  }

  function log(html, cls = "") {
    const line = document.createElement("div");
    line.className = `terminal-line ${cls}`;
    line.innerHTML = html;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
  }

  function setStatus(state, label) {
    statusDot.className = `status-dot ${state}`;
    statusText.textContent = label;
  }

  function clearAll() {
    terminal.innerHTML = "";
    resultsGrid.innerHTML = "";
    summaryPanel.hidden = true;
    findingsList.innerHTML = "";
    riskBadges.innerHTML = "";
    riskGauge.innerHTML = "";
    lastReport = null;
  }

  function addCard(icon, title, innerHtml) {
    const card = document.createElement("div");
    card.className = "card";
    card.innerHTML = `<p class="card-title">${icon}${title}</p>${innerHtml}`;
    resultsGrid.appendChild(card);
  }

  function listOrEmpty(items, formatter) {
    if (!items || items.length === 0) {
      return `<p class="empty">none found</p>`;
    }
    return `<ul>${items.map(formatter).join("")}</ul>`;
  }

  function renderPhase(msg) {
    const { phase, status, data, message } = msg;

    if (phase === "start") {
      setStatus("running", "scanning");
      log(`<span class="tag">[boot]</span> ${message}`);
      return;
    }

    if (phase === "error") {
      setStatus("error", "error");
      log(`<span class="err">[error]</span> ${message}`);
      return;
    }

    if (status === "running") {
      log(`<span class="tag">[${phase}]</span> ${message}`);
      return;
    }

    if (status !== "done") return;

    log(`<span class="ok">[${phase}] done</span> — ${message}`);

    switch (phase) {
      case "subdomains":
        addCard(ICONS.subdomains, `subdomains (${data.length})`,
          listOrEmpty(data, s => `<li>${s}</li>`));
        break;

      case "ports":
        addCard(ICONS.ports, `open ports (${data.length})`,
          listOrEmpty(data, p => `<li class="kv"><span>${p.port}</span><span class="kv-label">${p.service}</span></li>`));
        break;

      case "tech": {
        const rows = [];
        rows.push(`<li class="kv"><span class="kv-label">status</span><span>${data.status_code ?? "—"}</span></li>`);
        rows.push(`<li class="kv"><span class="kv-label">server</span><span>${data.server ?? "hidden"}</span></li>`);
        rows.push(`<li class="kv"><span class="kv-label">powered by</span><span>${data.powered_by ?? "hidden"}</span></li>`);
        if (data.technologies && data.technologies.length) {
          rows.push(`<li class="kv"><span class="kv-label">stack</span><span>${data.technologies.join(", ")}</span></li>`);
        }
        addCard(ICONS.tech, "tech fingerprint", `<ul>${rows.join("")}</ul>`);
        break;
      }

      case "headers": {
        const rows = [];
        rows.push(`<li class="kv"><span class="kv-label">present</span><span>${data.present.length}</span></li>`);
        rows.push(`<li class="kv"><span class="kv-label">missing</span><span>${data.missing.length}</span></li>`);
        if (data.cookies_flags && data.cookies_flags.length) {
          rows.push(`<li class="kv"><span class="kv-label">cookie flags</span><span>${data.cookies_flags.length} issue(s)</span></li>`);
        }
        addCard(ICONS.headers, "security headers", `<ul>${rows.join("")}</ul>`);
        break;
      }

      case "tls": {
        const rows = [];
        rows.push(`<li class="kv"><span class="kv-label">valid</span><span>${data.valid ? "yes" : "no"}</span></li>`);
        if (data.issuer) rows.push(`<li class="kv"><span class="kv-label">issuer</span><span>${data.issuer}</span></li>`);
        if (data.not_after) rows.push(`<li class="kv"><span class="kv-label">expires</span><span>${data.not_after}</span></li>`);
        addCard(ICONS.tls, "tls certificate", `<ul>${rows.join("")}</ul>`);
        break;
      }

      case "ai_summary":
        renderSummary(data);
        break;

      case "complete":
        lastReport = data;
        setStatus("done", "complete");
        break;
    }
  }

  // Builds a small ring chart (SVG) showing the proportion of
  // high/medium/low findings, with the total count in the center.
  function buildRiskGauge(counts) {
    const total = counts.high + counts.medium + counts.low;
    const size = 92;
    const stroke = 10;
    const r = (size - stroke) / 2;
    const cx = size / 2;
    const cy = size / 2;
    const circumference = 2 * Math.PI * r;

    const segments = [
      { value: counts.high, color: "var(--risk-high)" },
      { value: counts.medium, color: "var(--risk-med)" },
      { value: counts.low, color: "var(--risk-low)" },
    ];

    let offset = 0;
    let arcs = "";

    if (total === 0) {
      arcs = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--panel-border)" stroke-width="${stroke}" />`;
    } else {
      arcs += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--panel-border)" stroke-width="${stroke}" />`;
      segments.forEach(seg => {
        if (seg.value <= 0) return;
        const fraction = seg.value / total;
        const dash = fraction * circumference;
        arcs += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${seg.color}"
          stroke-width="${stroke}" stroke-dasharray="${dash} ${circumference - dash}"
          stroke-dashoffset="${-offset}" stroke-linecap="butt"
          transform="rotate(-90 ${cx} ${cy})" />`;
        offset += dash;
      });
    }

    return `
      <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
        ${arcs}
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" class="risk-gauge-total" font-size="22">${total}</text>
        <text x="${cx}" y="${cy + 16}" text-anchor="middle" class="risk-gauge-label" font-size="9">${total === 1 ? "finding" : "findings"}</text>
      </svg>
    `;
  }

  function overallLevel(counts) {
    if (counts.high > 0) return { level: "high", label: "high risk" };
    if (counts.medium > 0) return { level: "medium", label: "moderate risk" };
    if (counts.low > 0) return { level: "low", label: "low risk" };
    return { level: "none", label: "no issues flagged" };
  }

  function renderSummary(summary) {
    summaryPanel.hidden = false;
    summaryNarrative.textContent = summary.narrative;

    const counts = summary.risk_counts;
    riskGauge.innerHTML = buildRiskGauge(counts);

    const overall = overallLevel(counts);
    overallRiskTag.className = `overall-risk-tag ${overall.level}`;
    overallRiskTag.textContent = overall.label;

    riskBadges.innerHTML = `
      <span class="risk-badge high">${counts.high} high</span>
      <span class="risk-badge medium">${counts.medium} med</span>
      <span class="risk-badge low">${counts.low} low</span>
    `;

    if (!summary.findings.length) {
      findingsList.innerHTML = `<p class="empty" style="font-family:var(--mono); color:var(--text-muted)">no findings flagged by heuristic engine</p>`;
      return;
    }

    findingsList.innerHTML = summary.findings.map(f => `
      <div class="finding ${f.risk}">
        <div class="finding-title">${f.title}</div>
        <div class="finding-meta">${f.category} · ${f.framework}</div>
        <div class="finding-rec">${f.recommendation}</div>
      </div>
    `).join("");
  }

  function startScan() {
    const target = targetInput.value.trim();
    if (!target) {
      targetInput.focus();
      return;
    }

    clearAll();
    scanBtn.disabled = true;
    setStatus("running", "connecting");
    log(`<span class="tag">[init]</span> connecting to recon backend...`);

    ws = new WebSocket(wsUrl());

    ws.onopen = () => {
      ws.send(target);
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        renderPhase(msg);
      } catch (e) {
        log(`<span class="err">[client] failed to parse server message</span>`);
      }
    };

    ws.onerror = () => {
      setStatus("error", "conn error");
      log(`<span class="err">[client] websocket error — is the backend running on this host/port?</span>`);
    };

    ws.onclose = (event) => {
      scanBtn.disabled = false;

      if (event.code === 4429) {
        setStatus("error", "rate limited");
        log(`<span class="err">[limit] ${event.reason || "too many scans — please wait before trying again"}</span>`);
        return;
      }

      if (event.code === 4503) {
        setStatus("error", "busy");
        log(`<span class="err">[busy] ${event.reason || "server is handling other scans right now — try again in a moment"}</span>`);
        return;
      }

      if (statusText.textContent === "scanning" || statusText.textContent === "connecting") {
        setStatus("error", "closed");
      }
    };
  }

  scanBtn.addEventListener("click", startScan);
  targetInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") startScan();
  });

  exportBtn.addEventListener("click", () => {
    if (!lastReport) return;
    const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `recon-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
})();
