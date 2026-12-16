(() => {
  const nativeApi = window.decentraEyesNative || null;

  const state = {
    hubUrl: "http://127.0.0.1:8000",
    portalUrl: "https://decentraeyes-portal.decentraeyes-hub.workers.dev",
    githubUrl: "https://github.com/Tamk-Phils/DecentraEYES",
    token: null,
    username: null,
    role: null,
    timer: null,
    clockTimer: null,
    latestUpdate: null,
    appVersion: "0.2.0",
    currentView: "dashboard",
    selectedDeviceId: null,
    selectedIncidentId: null,
    selectedConnectTab: "linux",
    bootstrapInfo: null,
    lastData: {},
  };

  function el(id) { return document.getElementById(id); }
  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
  function toast(msg, isErr = false) {
    const t = el("toast-bar");
    if (!t) return;
    t.textContent = msg;
    t.style.color = isErr ? "var(--danger)" : "var(--good)";
  }
  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }
  function runAction(fn) {
    return async (...args) => {
      try {
        await fn(...args);
      } catch (err) {
        toast(err?.message || "Action failed", true);
      }
    };
  }

  async function apiFetch(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    const resp = await fetch(`${state.hubUrl}${path}`, { ...opts, headers });
    if (resp.status === 401 && state.token) {
      signOut("Session expired. Please sign in again.");
      throw new Error("Session expired");
    }
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try { const j = await resp.json(); detail = j.detail || j.error?.message || detail; } catch (_) {}
      throw new Error(detail);
    }
    const ct = resp.headers.get("content-type") || "";
    return ct.includes("application/json") ? resp.json() : resp.text();
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  async function saveBytesLocally(suggestedFilename, arrayBuffer, mimeType) {
    if (nativeApi?.saveFile) {
      const b64 = arrayBufferToBase64(arrayBuffer);
      const res = await nativeApi.saveFile(suggestedFilename, b64);
      if (res?.canceled) return { saved: false, canceled: true };
      if (!res?.ok) throw new Error(res?.error || "Failed to save file");
      return { saved: true, filePath: res.filePath };
    }
    const blob = new Blob([arrayBuffer], { type: mimeType || "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = suggestedFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    return { saved: true, filePath: suggestedFilename };
  }

  async function downloadWithAuth(path, suggestedFilename) {
    const headers = {};
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    const resp = await fetch(`${state.hubUrl}${path}`, { headers });
    if (!resp.ok) {
      let detail = `Download failed (HTTP ${resp.status})`;
      try { const j = await resp.json(); detail = j.detail || detail; } catch (_) {}
      throw new Error(detail);
    }
    const buf = await resp.arrayBuffer();
    const ct = resp.headers.get("content-type") || "application/octet-stream";
    return saveBytesLocally(suggestedFilename, buf, ct);
  }

  // Three-state Color Scheme Toggle (Modern Web Guidance)
  const metaTheme = document.querySelector('meta[name="color-scheme"]');
  el("theme-toggle-btn")?.addEventListener("click", () => {
    const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const isCurrentlyDark = metaTheme.content === "dark" || (metaTheme.content === "light dark" && sysDark);
    const next = isCurrentlyDark ? "light" : "dark";
    const matchesSys = (next === "dark" && sysDark) || (next === "light" && !sysDark);
    try {
      if (matchesSys) localStorage.removeItem("color-scheme");
      else localStorage.setItem("color-scheme", next);
    } catch (_) {}
    metaTheme.content = matchesSys ? "light dark" : next;
  });

  async function probeBootstrap(autoStartIfDown = false) {
    const hub = (el("login-hub")?.value || state.hubUrl).trim().replace(/\/+$/, "");
    state.hubUrl = hub;
    try {
      const r = await fetch(`${hub}/api/v1/auth/bootstrap-status`, { signal: AbortSignal.timeout(1500) });
      if (!r.ok) return null;
      const info = await r.json();
      state.bootstrapInfo = info;
      const setupBanner = el("auth-setup-banner");
      const signupHint = el("signup-role-hint");
      if (info.needs_setup) {
        if (setupBanner) setupBanner.hidden = false;
        if (signupHint) signupHint.textContent = "Fresh Hub ready: creating this first account grants Owner (Admin) access to manage Verified Hosts & security controls.";
      } else {
        if (setupBanner) setupBanner.hidden = true;
        if (signupHint) signupHint.textContent = "This Hub already has an administrator. Self-registered accounts start with Viewer permissions until promoted.";
      }
      return info;
    } catch (_) {
      if (autoStartIfDown && nativeApi && hub.includes("127.0.0.1")) {
        const res = await nativeApi.startLocalBackend();
        if (res.ok) {
          el("login-error").textContent = "";
          return probeBootstrap(false);
        }
      }
      return null;
    }
  }

  // Init native Electron info & bootstrap check
  (async () => {
    if (nativeApi) {
      try {
        const info = await nativeApi.getAppInfo();
        state.appVersion = info.version;
        if (info.portalUrl) state.portalUrl = info.portalUrl;
        if (info.githubUrl) state.githubUrl = info.githubUrl;
        if (info.defaultHubUrl) el("login-hub").value = info.defaultHubUrl;
        el("auth-app-meta").textContent = `Desktop v${info.version} (${info.platform}/${info.arch}) · Portal: ${state.portalUrl}`;
      } catch (_) {}
      nativeApi.onUpdateStatus((u) => {
        if (u.state === "available") showUpdateBanner(u);
      });
    }
    el("set-portal-url").textContent = state.portalUrl;
    el("set-github-url").textContent = state.githubUrl;
    await probeBootstrap(true);
  })();

  el("login-hub")?.addEventListener("change", () => probeBootstrap(false));

  function showUpdateBanner(u) {
    state.latestUpdate = u;
    const banner = el("update-banner");
    el("update-banner-text").textContent = `Update v${u.latest_version} available (${u.release_notes || "Auto-update ready"})`;
    banner.hidden = !u.update_available;
    el("update-detail-text").textContent = u.update_available
      ? `Installed v${state.appVersion} -> Latest v${u.latest_version}`
      : `Up to date (v${state.appVersion}). Auto-checking updates from Cloudflare Edge & Hub.`;
  }

  async function runUpdateCheck() {
    try {
      const data = nativeApi
        ? await nativeApi.checkForUpdates(state.hubUrl)
        : await fetch(`${state.hubUrl}/api/v1/updates/check?current_version=${encodeURIComponent(state.appVersion)}`).then((r) => r.json());
      showUpdateBanner(data);
      toast(data.update_available ? `Update v${data.latest_version} available.` : `DecentraEYES is up to date (v${state.appVersion}).`);
    } catch (err) {
      toast(`Update check failed: ${err.message}`, true);
    }
  }

  el("check-update-btn")?.addEventListener("click", runUpdateCheck);
  el("settings-update-btn")?.addEventListener("click", runUpdateCheck);
  el("install-update-btn")?.addEventListener("click", runAction(async () => {
    const url = state.latestUpdate?.download_url || state.portalUrl;
    if (nativeApi) await nativeApi.downloadAndInstallUpdate(url);
    else window.open(url, "_blank");
  }));
  el("open-website-btn")?.addEventListener("click", () => {
    if (nativeApi) nativeApi.openExternal(state.portalUrl);
    else window.open(state.portalUrl, "_blank");
  });
  el("open-github-btn")?.addEventListener("click", () => {
    if (nativeApi) nativeApi.openExternal(state.githubUrl);
    else window.open(state.githubUrl, "_blank");
  });

  // Auth Gate Controls
  el("toggle-pw-btn")?.addEventListener("click", () => {
    const pw = el("login-password");
    const isPw = pw.type === "password";
    pw.type = isPw ? "text" : "password";
    el("toggle-pw-btn").textContent = isPw ? "Hide" : "Show";
  });

  el("start-hub-btn")?.addEventListener("click", runAction(async () => {
    if (!nativeApi) return toast("Start Hub using: python3 -m decentraeyes.backend.app");
    toast("Starting DecentraEYES Local Hub...");
    const res = await nativeApi.startLocalBackend();
    toast(res.message, !res.ok);
    el("login-error").textContent = res.ok ? "" : res.message;
    if (res.ok) await probeBootstrap(false);
  }));

  el("login-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    el("login-error").textContent = "";
    state.hubUrl = el("login-hub").value.trim().replace(/\/+$/, "");
    try {
      const res = await fetch(`${state.hubUrl}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: el("login-username").value.trim(),
          password: el("login-password").value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Invalid credentials");
      enterAuthenticatedApp(data);
    } catch (err) {
      el("login-error").textContent = `Sign-in failed: ${err.message}`;
    }
  });

  const signupDlg = el("signup-dialog");
  el("open-signup-btn")?.addEventListener("click", async () => {
    await probeBootstrap(true);
    signupDlg?.showModal();
  });
  el("signup-cancel-btn")?.addEventListener("click", () => signupDlg?.close());
  el("signup-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    el("signup-error").textContent = "";
    state.hubUrl = el("login-hub").value.trim().replace(/\/+$/, "");
    try {
      const res = await fetch(`${state.hubUrl}/api/v1/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: el("signup-username").value.trim(),
          email: el("signup-email").value.trim() || null,
          password: el("signup-password").value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Registration failed");
      signupDlg?.close();
      toast(`Account ${data.username} created (${data.role}).`);
      enterAuthenticatedApp(data);
    } catch (err) {
      el("signup-error").textContent = err.message;
    }
  });

  const pwDlg = el("password-dialog");
  el("change-pw-open-btn")?.addEventListener("click", () => pwDlg?.showModal());
  el("pw-cancel-btn")?.addEventListener("click", () => pwDlg?.close());
  el("password-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    el("pw-error").textContent = "";
    try {
      await apiFetch("/api/v1/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: el("cur-pw").value, new_password: el("new-pw").value }),
      });
      pwDlg?.close();
      el("cur-pw").value = "";
      el("new-pw").value = "";
      toast("Account password updated.");
    } catch (err) {
      el("pw-error").textContent = err.message;
    }
  });

  function updateClock() {
    const c = el("dv-clock");
    if (!c) return;
    const now = new Date();
    const iso = now.toISOString();
    c.textContent = `${iso.slice(0, 10)}  ${now.toTimeString().slice(0, 8)}`;
  }

  function enterAuthenticatedApp(tokData) {
    state.token = tokData.access_token;
    state.username = tokData.username;
    state.role = tokData.role;
    el("auth-gate").hidden = true;
    el("app-shell").hidden = false;
    el("user-pill").textContent = `${state.username} (${state.role})`;
    el("login-password").value = "";
    updateClock();
    if (state.clockTimer) clearInterval(state.clockTimer);
    state.clockTimer = setInterval(updateClock, 1000);
    refreshAll();
    runUpdateCheck();
    resetAutoRefresh();
  }

  function signOut(reason = "Signed out.") {
    if (state.token) {
      fetch(`${state.hubUrl}/api/v1/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.token}` },
      }).catch(() => {});
    }
    state.token = null;
    state.username = null;
    state.role = null;
    if (state.timer) clearInterval(state.timer);
    if (state.clockTimer) clearInterval(state.clockTimer);
    el("app-shell").hidden = true;
    el("auth-gate").hidden = false;
    el("login-error").textContent = reason;
  }

  el("logout-btn")?.addEventListener("click", () => signOut("Signed out."));

  function switchView(viewName, subTab = null) {
    state.currentView = viewName;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
    if (viewName === "endpoints" && subTab) {
      document.querySelector(`.ep-tab[data-eptab="${subTab}"]`)?.click();
    }
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  el("collapse-sidebar-btn")?.addEventListener("click", () => el("sidebar")?.classList.toggle("collapsed"));
  el("topbar-bell-btn")?.addEventListener("click", () => switchView("detection"));

  // Endpoints Subtabs & Verified Host Connect Wizard
  function switchEpTab(tab) {
    document.querySelectorAll(".ep-tab").forEach((x) => x.classList.toggle("active", x.dataset.eptab === tab));
    el("ep-panel-inventory").hidden = tab !== "inventory";
    el("ep-panel-seats").hidden = tab !== "seats";
    el("ep-panel-connect").hidden = tab !== "connect";
  }
  document.querySelectorAll(".ep-tab").forEach((b) => {
    b.addEventListener("click", () => switchEpTab(b.dataset.eptab));
  });
  el("goto-pending-seats-btn")?.addEventListener("click", () => switchEpTab("seats"));

  function renderConnectWizard() {
    const ifaces = state.lastData.overview?.hub_interfaces || state.bootstrapInfo?.interfaces || [];
    const primaryLan = ifaces.find((x) => x.kind === "wifi" || x.kind === "lan")?.url || state.hubUrl;
    const vboxUrl = ifaces.find((x) => x.kind === "virtualbox" || x.kind === "vmware")?.url || primaryLan;

    const listEl = el("hub-addresses-list");
    if (listEl) {
      const cards = [];
      cards.push(`<div class="host-addr-box"><small>Wi-Fi / LAN Address</small><code>${esc(primaryLan)}</code></div>`);
      if (vboxUrl !== primaryLan) {
        cards.push(`<div class="host-addr-box"><small>VirtualBox / VM Address</small><code>${esc(vboxUrl)}</code></div>`);
      }
      cards.push(`<div class="host-addr-box"><small>Public Installer Website</small><code>${esc(state.portalUrl)}</code></div>`);
      listEl.innerHTML = cards.join("");
    }

    const chosenUrl = state.selectedConnectTab === "vbox" ? vboxUrl : primaryLan;
    const cmdEl = el("connect-cmd-hint");
    const noteEl = el("connect-extra-note");
    if (state.selectedConnectTab === "windows") {
      cmdEl.textContent = `powershell -ExecutionPolicy Bypass -Command "irm '${state.portalUrl}/api/v1/installer/windows.ps1' -OutFile install.ps1; .\\install.ps1 -HubUrl '${chosenUrl}'"`;
      noteEl.textContent = "Run in PowerShell on the target Windows machine (or Windows VM). Then click Go to Pending Seat Requests and click Grant Permission.";
    } else if (state.selectedConnectTab === "vbox") {
      cmdEl.textContent = `# 1) In VirtualBox VM Settings -> Network -> choose 'Bridged Adapter' (or Host-Only)\n# 2) Inside the VM terminal run:\ncurl -fsSL ${state.portalUrl}/api/v1/installer/linux.sh | bash -s -- ${chosenUrl}`;
      noteEl.textContent = `VirtualBox Host address detected: ${chosenUrl}. After running inside the VM, open Pending Seat Requests to approve the VM.`;
    } else {
      cmdEl.textContent = `curl -fsSL ${state.portalUrl}/api/v1/installer/linux.sh | bash -s -- ${chosenUrl}`;
      noteEl.textContent = `Run on any Ubuntu / Debian / Kali laptop on the same Wi-Fi/LAN. Or download the Offline Connector (.zip) above if the laptop has no internet.`;
    }
  }

  document.querySelectorAll(".js-conn-tab").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".js-conn-tab").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.selectedConnectTab = b.dataset.conntab || "linux";
      renderConnectWizard();
    });
  });

  function resetAutoRefresh() {
    if (state.timer) clearInterval(state.timer);
    if (el("auto-refresh-chk")?.checked && state.token) {
      state.timer = setInterval(() => refreshAll().catch(() => {}), 5000);
    }
  }
  el("auto-refresh-chk")?.addEventListener("change", resetAutoRefresh);
  el("refresh-now-btn")?.addEventListener("click", () => refreshAll().catch((e) => toast(e.message, true)));
  ["global-search", "ep-search", "flt-online", "flt-offline", "flt-attention", "flt-win", "flt-linux", "flt-role"].forEach((id) => {
    el(id)?.addEventListener("input", () => renderEndpoints());
    el(id)?.addEventListener("change", () => renderEndpoints());
  });
  el("global-search")?.addEventListener("input", () => refreshAll().catch(() => {}));

  // ==============================================================
  // CHART RENDERER 1: METABASE LIGHT MODE IT MONITORING CHARTS
  // ==============================================================
  function renderLightDashboard(data) {
    const { overview, devices, pendingSeats, discovered, alerts, events, liveNet, netSummary, nearbyWifi, integrity } = data;
    const lanHosts = discovered.hosts || [];
    const totalHosts = Math.max(overview.total_devices || 0, lanHosts.length);
    const openAlerts = overview.open_alerts ?? 0;
    const pendingCnt = overview.pending_seats ?? pendingSeats.filter((p) => p.status === "pending").length;
    const totalEv = Math.max(1, overview.total_events || 1);
    const protPct = Math.max(50, Math.min(100, Math.round(100 - (openAlerts / totalEv) * 100)));

    el("mb-mode-pill").textContent = `Mode: ${String(overview.detection_mode || "hybrid").toUpperCase()}`;
    el("mb-ips-pill").textContent = `IPS: ${overview.ips_policy || "balanced"}`;
    el("mb-portal-label").textContent = `Hub: ${state.hubUrl} | LAN Sharing: ${overview.lan_sharing_enabled ? "ON" : "Local"}`;

    el("mb-kpi-hosts").textContent = totalHosts;
    el("mb-kpi-threats").textContent = openAlerts;
    el("mb-kpi-pending").textContent = pendingCnt;
    el("mb-kpi-prot").textContent = `${protPct}%`;
    el("mb-kpi-blocks").textContent = overview.active_ips_blocks ?? 0;
    el("mb-kpi-events").textContent = overview.verified_events ?? 0;

    // Attention bullets
    const bullets = [];
    if (pendingCnt > 0) bullets.push(`${pendingCnt} remote host seat request(s) waiting for Grant Permission under Verified Hosts.`);
    if (openAlerts > 0) bullets.push(`${openAlerts} active security alert(s) detected (${overview.critical_alerts || 0} critical, ${overview.high_alerts || 0} high).`);
    if (overview.rejected_events > 0) bullets.push(`${overview.rejected_events} tampered/unsigned message(s) rejected by cryptographic verification.`);
    if ((overview.active_ips_blocks || 0) > 0) bullets.push(`${overview.active_ips_blocks} source IP(s) currently contained by Active Intrusion Prevention.`);
    if (bullets.length === 0) bullets.push("All verified endpoints, wireless routers, and LAN baselines are operating cleanly with zero open alerts.");
    el("mb-attention-list").innerHTML = bullets.map((b) => `<li>${esc(b)}</li>`).join("");

    // Class status table
    const winDevs = devices.filter((d) => String(d.os_name || "").toLowerCase().includes("win"));
    const linDevs = devices.filter((d) => !String(d.os_name || "").toLowerCase().includes("win"));
    const rows = [
      ["Linux Hosts", linDevs.length, linDevs.filter((d) => d.status === "online").length, 0, linDevs.filter((d) => d.status !== "online").length],
      ["Windows Hosts", winDevs.length, winDevs.filter((d) => d.status === "online").length, 0, winDevs.filter((d) => d.status !== "online").length],
      ["Discovered LAN/VMs", lanHosts.length, lanHosts.length, pendingCnt, 0],
      ["Wi-Fi Routers", nearbyWifi.length, nearbyWifi.filter((w) => w.trusted).length, nearbyWifi.filter((w) => !w.trusted).length, 0],
    ];
    el("mb-class-tbody").innerHTML = rows.map(([cls, mon, up, pend, down]) => {
      const pct = mon ? `${((up / mon) * 100).toFixed(1)}%` : "100.0%";
      return `<tr><th>${esc(cls)}</th><td>${mon}</td><td>${up}</td><td>${pend}</td><td>${down}</td><td>${pct}</td></tr>`;
    }).join("");

    // Multi-color Metabase Donut
    const palette = ["#509ee3", "#88bf4d", "#f9cf48", "#a989c5", "#ef8c8c"];
    const critC = overview.critical_alerts || 0;
    const highC = overview.high_alerts || 0;
    const medC = overview.medium_alerts || 0;
    const verC = Math.max(1, overview.verified_events || 1);
    const slices = [
      { label: "Verified Safe Flows", val: verC, col: palette[1] },
      { label: "Critical Threats", val: critC, col: palette[4] },
      { label: "High Severity", val: highC, col: palette[2] },
      { label: "Medium / Wi-Fi", val: medC, col: palette[3] },
      { label: "LAN Probes", val: lanHosts.length || 1, col: palette[0] },
    ];
    const sum = slices.reduce((a, s) => a + s.val, 0) || 1;
    el("mb-donut-legend").innerHTML = slices.map((s) => `
      <div class="mb-leg-row">
        <span class="mb-leg-label"><span class="mb-swatch" style="background:${s.col}"></span>${esc(s.label)}</span>
        <strong>${((s.val / sum) * 100).toFixed(1)}%</strong>
      </div>
    `).join("");

    const r = 46, circ = 2 * Math.PI * r;
    let offset = 0;
    const arcs = slices.map((s) => {
      const len = (s.val / sum) * circ;
      const seg = `<circle cx="65" cy="65" r="${r}" fill="none" stroke="${s.col}" stroke-width="16" stroke-dasharray="${len.toFixed(1)} ${circ.toFixed(1)}" stroke-dashoffset="${(-offset).toFixed(1)}" transform="rotate(-90 65 65)"/>`;
      offset += len;
      return seg;
    }).join("");
    el("mb-donut-svg").innerHTML = `
      <svg viewBox="0 0 130 130" width="134" height="134">
        ${arcs}
        <text x="65" y="63" text-anchor="middle" fill="#1e293b" font-size="18" font-weight="700">${openAlerts}</text>
        <text x="65" y="79" text-anchor="middle" fill="#64748b" font-size="9.5">Open alerts</text>
      </svg>`;

    // Stacked vertical bars (Events & Alerts across 10 buckets)
    const bins = 10;
    const infoBins = new Array(bins).fill(0);
    const medBins = new Array(bins).fill(0);
    const critBins = new Array(bins).fill(0);
    events.forEach((_e, i) => { infoBins[i % bins] += 1; });
    alerts.forEach((a, i) => {
      const idx = i % bins;
      if (a.severity === "critical" || a.severity === "high") critBins[idx] += 1;
      else medBins[idx] += 1;
    });
    const maxB = Math.max(4, ...infoBins.map((v, i) => v + medBins[i] + critBins[i]));
    const W = 460, H = 165, base = 142;
    const barsSvg = infoBins.map((v, i) => {
      const x = 32 + i * 41;
      const h1 = (critBins[i] / maxB) * 112;
      const h2 = (medBins[i] / maxB) * 112;
      const h3 = (v / maxB) * 112;
      return `
        <rect x="${x}" y="${(base - h1).toFixed(1)}" width="24" height="${h1.toFixed(1)}" fill="#ef8c8c"/>
        <rect x="${x}" y="${(base - h1 - h2).toFixed(1)}" width="24" height="${h2.toFixed(1)}" fill="#f9cf48"/>
        <rect x="${x}" y="${(base - h1 - h2 - h3).toFixed(1)}" width="24" height="${h3.toFixed(1)}" fill="#509ee3"/>
        <text x="${x + 12}" y="157" text-anchor="middle" fill="#64748b" font-size="9">T-${bins - i}</text>`;
    }).join("");
    el("mb-stacked-bar-svg").innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}"><line x1="20" y1="${base}" x2="${W - 10}" y2="${base}" stroke="#e2e8f0"/>${barsSvg}</svg>`;

    // Crisp multi-line availability chart
    const ptsA = infoBins.map((v, i) => `${(32 + i * 44).toFixed(1)},${(130 - Math.min(100, v * 12 + 65)).toFixed(1)}`).join(" ");
    const ptsB = critBins.map((v, i) => `${(32 + i * 44).toFixed(1)},${(130 - Math.min(95, v * 18 + 20)).toFixed(1)}`).join(" ");
    el("mb-avail-line-svg").innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
        <line x1="20" y1="35" x2="${W - 10}" y2="35" stroke="#f1f5f9"/>
        <line x1="20" y1="85" x2="${W - 10}" y2="85" stroke="#f1f5f9"/>
        <line x1="20" y1="135" x2="${W - 10}" y2="135" stroke="#e2e8f0"/>
        <polyline points="${ptsA}" fill="none" stroke="#88bf4d" stroke-width="2.2"/>
        <polyline points="${ptsB}" fill="none" stroke="#509ee3" stroke-width="2"/>
      </svg>`;

    // Core Services table
    const services = [
      ["Cryptographic Event Verifier (Ed25519)", overview.rejected_events ? "Attention" : "Operational", `${overview.verified_events || 0} verified, ${overview.rejected_events || 0} rejected`, "100%"],
      ["Network LAN & VirtualBox Discovery", "Operational", `${lanHosts.length} LAN/VM host(s) mapped`, "100%"],
      ["Wi-Fi Evil-Twin & Deauth Monitor", "Operational", `${nearbyWifi.length} access point(s) inspected`, "99.8%"],
      ["Active Intrusion Prevention (IPS)", "Operational", `Policy: ${overview.ips_policy || "balanced"} (${overview.active_ips_blocks || 0} blocked)`, "100%"],
      ["Progressive Learning Anomaly AI", "Operational", `${overview.suppressed_noise_events || 0} false alarms damped automatically`, `${protPct}%`],
    ];
    el("mb-services-tbody").innerHTML = services.map(([s, st, note, cov]) => `
      <tr><th>${esc(s)}</th><td><span class="tag ${st === "Operational" ? "tag-good" : "tag-medium"}">${esc(st)}</span></td><td>${esc(note)}</td><td>${esc(cov)}</td></tr>
    `).join("");

    // Network line & Horizontal bars
    const protos = (netSummary.protocols || []).length ? netSummary.protocols.slice(0, 5) : [{ protocol: "TCP", packets: (liveNet.connections || []).length || 12 }];
    const pMax = Math.max(1, ...protos.map((p) => p.packets || 1));
    el("mb-net-line-svg").innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
        <line x1="20" y1="138" x2="${W - 10}" y2="138" stroke="#e2e8f0"/>
        <path d="M25,112 C95,95 160,118 240,86 C315,62 385,96 445,68" fill="none" stroke="#509ee3" stroke-width="2.2"/>
        <path d="M25,126 C110,120 185,115 260,108 C335,102 395,114 445,98" fill="none" stroke="#a989c5" stroke-width="2"/>
      </svg>`;
    el("mb-proto-hbar-svg").innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
        ${protos.map((p, i) => {
          const y = 18 + i * 28;
          const bw = Math.max(24, ((p.packets || 1) / pMax) * 290);
          return `<text x="14" y="${y + 13}" fill="#475569" font-size="11" font-weight="600">${esc(p.protocol)}</text>
                  <rect x="92" y="${y}" width="${bw.toFixed(1)}" height="16" fill="#509ee3" rx="2"/>
                  <text x="${(98 + bw).toFixed(1)}" y="${y + 12}" fill="#1e293b" font-size="11" font-weight="700">${esc(p.packets)}</text>`;
        }).join("")}
      </svg>`;

    const hostRows = devices.slice(0, 10).map((d) => `
      <tr><th>${esc(d.hostname)} (${esc(d.ip_address || "-")})</th><td>${esc(d.os_name)}</td><td>${esc(d.cpu_percent)}%</td><td>${esc(d.memory_percent)}%</td><td>Agent</td><td><span class="tag ${d.status === "online" ? "tag-good" : "tag-high"}">${esc(d.status)}</span></td></tr>
    `);
    el("mb-hosts-tbody").innerHTML = hostRows.join("") || `<tr><td colspan="6">No verified hosts yet — click Add Verified Host above to connect your first machine.</td></tr>`;
  }

  // ==============================================================
  // CHART RENDERER 2: DATAV DARK MODE NOC GRID CHARTS
  // ==============================================================
  function svgMiniRing(pct, color1, color2, centerText) {
    const r = 34, c = 2 * Math.PI * r;
    const d1 = ((Math.max(10, Math.min(95, pct)) / 100) * c).toFixed(1);
    return `
      <svg viewBox="0 0 96 96" width="96" height="96" style="margin:0 auto;">
        <circle cx="48" cy="48" r="${r}" fill="none" stroke="#0c264d" stroke-width="11"/>
        <circle cx="48" cy="48" r="${r}" fill="none" stroke="${color1}" stroke-width="11" stroke-dasharray="${d1} ${c.toFixed(1)}" transform="rotate(-90 48 48)"/>
        <circle cx="48" cy="48" r="${r}" fill="none" stroke="${color2}" stroke-width="11" stroke-dasharray="16 ${c.toFixed(1)}" transform="rotate(140 48 48)"/>
        <text x="48" y="52" text-anchor="middle" fill="#e6f1ff" font-size="13" font-weight="700">${esc(centerText)}</text>
      </svg>`;
  }

  function renderDarkDashboard(data) {
    const { overview, devices, discovered, alerts, events, nearbyWifi } = data;
    const lanHosts = discovered.hosts || [];
    const totalEp = Math.max(devices.length, 1);
    const onlineEp = overview.devices_online ?? devices.filter((d) => d.status === "online").length;

    el("dv-ep-on").textContent = onlineEp;
    el("dv-ep-tot").textContent = overview.total_devices ?? 0;
    el("dv-net-cnt").textContent = lanHosts.length;
    el("dv-wifi-cnt").textContent = nearbyWifi.length;
    el("dv-verified-cnt").textContent = overview.verified_events ?? 0;
    el("dv-threat-cnt").textContent = overview.open_alerts ?? 0;
    el("dv-ips-cnt").textContent = `${overview.active_ips_blocks ?? 0} blocked`;
    el("dv-fp-cnt").textContent = `${overview.suppressed_noise_events ?? 0} suppressed`;
    el("dv-hero-total").textContent = Number(overview.total_events || 0).toLocaleString();

    el("dv-ring-endpoints").innerHTML = svgMiniRing(Math.round((onlineEp / totalEp) * 100), "#38bdf8", "#10b981", `${onlineEp}/${overview.total_devices || 0}`);
    const trustedWifi = nearbyWifi.filter((w) => w.trusted).length;
    el("dv-ring-wireless").innerHTML = svgMiniRing(nearbyWifi.length ? Math.round((trustedWifi / nearbyWifi.length) * 100) : 85, "#8b5cf6", "#f59e0b", `${lanHosts.length + nearbyWifi.length}`);

    // Top-right 9 vertical gradient bars (with highest alert bucket in crimson red)
    const buckets = new Array(9).fill(1);
    events.forEach((_e, i) => { buckets[i % 9] += 2; });
    alerts.forEach((_a, i) => { buckets[(i + 4) % 9] += 5; });
    const peakIdx = buckets.indexOf(Math.max(...buckets));
    const maxBar = Math.max(6, ...buckets);
    el("dv-sop-bars-svg").innerHTML = `
      <svg viewBox="0 0 380 128" width="380" height="128">
        <defs>
          <linearGradient id="dvCyanBar" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#0284c7" stop-opacity="0.35"/></linearGradient>
          <linearGradient id="dvRedBar" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#ff3b30"/><stop offset="100%" stop-color="#991b1b" stop-opacity="0.65"/></linearGradient>
        </defs>
        ${buckets.map((v, i) => {
          const x = 18 + i * 40;
          const h = Math.max(14, (v / maxBar) * 90);
          const isHot = i === peakIdx && alerts.length > 0;
          return `
            <rect x="${x}" y="12" width="18" height="94" fill="#071a38"/>
            <rect x="${x}" y="${(106 - h).toFixed(1)}" width="18" height="${h.toFixed(1)}" fill="${isHot ? "url(#dvRedBar)" : "url(#dvCyanBar)"}"/>
            <text x="${x + 9}" y="121" text-anchor="middle" fill="#7ea4d4" font-size="9">S${i + 1}</text>`;
        }).join("")}
      </svg>`;

    // Left Glowing Dual-Line Trend Chart (Exact DataV look with ringed dots & blue gradient fill)
    const tW = 360, tH = 260, ptsC = [], ptsA = [];
    for (let i = 0; i < 9; i++) {
      const x = 28 + i * 38;
      const evV = events.filter((_e, idx) => idx % 9 === i).length + ((i % 3) + 1);
      const alV = alerts.filter((_a, idx) => idx % 9 === i).length;
      const y1 = 225 - Math.min(185, evV * 24 + 25);
      const y2 = 225 - Math.min(165, alV * 30 + (i * 12));
      ptsC.push([x, y1]);
      ptsA.push([x, y2]);
    }
    const lineC = ptsC.map((p) => p.join(",")).join(" ");
    const lineA = ptsA.map((p) => p.join(",")).join(" ");
    el("dv-trend-line-svg").innerHTML = `
      <svg viewBox="0 0 ${tW} ${tH}" width="${tW}" height="${tH}">
        <defs><linearGradient id="dvTrendFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#1e88e5" stop-opacity="0.45"/><stop offset="100%" stop-color="#040d21" stop-opacity="0.02"/></linearGradient></defs>
        ${[55, 110, 165, 225].map((y) => `<line x1="20" y1="${y}" x2="345" y2="${y}" stroke="#0e3a6e" stroke-width="1"/>`).join("")}
        <polygon points="28,225 ${lineC} 332,225" fill="url(#dvTrendFill)"/>
        <polyline points="${lineC}" fill="none" stroke="#38bdf8" stroke-width="2.2"/>
        <polyline points="${lineA}" fill="none" stroke="#60a5fa" stroke-width="1.8" stroke-dasharray="0"/>
        ${ptsC.map(([x, y]) => `<circle cx="${x}" cy="${y}" r="4" fill="#38bdf8" stroke="#e6f1ff" stroke-width="1.5"/>`).join("")}
        ${ptsA.map(([x, y]) => `<circle cx="${x}" cy="${y}" r="3.5" fill="#040d21" stroke="#fb7185" stroke-width="1.8"/>`).join("")}
        ${ptsC.map(([x], idx) => `<text x="${x}" y="244" text-anchor="middle" fill="#7ea4d4" font-size="9">${idx + 1}</text>`).join("")}
      </svg>`;

    // Center 3 Subsystem Gauges
    const openA = overview.open_alerts || 0;
    const totalEv = Math.max(1, overview.total_events || 1);
    const idpsScore = Math.max(60, 100 - openA * 4);
    const wifiScore = nearbyWifi.some((w) => !w.trusted) ? 78 : 98;
    const aiScore = Math.min(99, 80 + Math.round((overview.suppressed_noise_events || 0) * 3));
    el("dv-gauges-3-host").innerHTML = [
      ["Direct IDPS", idpsScore, "#10b981", "#38bdf8"],
      ["Wi-Fi Guard", wifiScore, "#f59e0b", "#ef4444"],
      ["Progressive AI", aiScore, "#3b82f6", "#a855f7"],
    ].map(([lbl, pct, c1, c2]) => `<div>${svgMiniRing(pct, c1, c2, `${pct}%`)}<div class="dv-gauge-lbl">${esc(lbl)}</div></div>`).join("");

    // Right Inverted Pyramid Funnel (Low/Med/High/Critical + Verified)
    el("dv-funnel-svg").innerHTML = `
      <svg viewBox="0 0 360 126" width="360" height="126">
        <polygon points="30,10 270,10 245,35 55,35" fill="#3b82f6"/>
        <polygon points="55,35 245,35 220,60 80,60" fill="#10b981"/>
        <polygon points="80,60 220,60 195,85 105,85" fill="#f59e0b"/>
        <polygon points="105,85 195,85 150,118" fill="#ef4444"/>
        <text x="278" y="26" fill="#7ea4d4" font-size="10.5">Verified: ${overview.verified_events || 0}</text>
        <text x="252" y="51" fill="#7ea4d4" font-size="10.5">Med/Low: ${(overview.medium_alerts || 0) + (overview.low_alerts || 0)}</text>
        <text x="226" y="76" fill="#7ea4d4" font-size="10.5">High: ${overview.high_alerts || 0}</text>
        <text x="200" y="103" fill="#fb7185" font-size="10.5" font-weight="700">Critical: ${overview.critical_alerts || 0}</text>
      </svg>`;

    // Right Bottom Live Host/Alert Matrix
    el("dv-matrix-tbody").innerHTML = alerts.slice(0, 6).map((a) => `
      <tr>
        <td>${esc((a.created_at || "").slice(11, 19))}</td>
        <th>${esc((a.device_id || "").slice(0, 14))}</th>
        <td>${esc(a.source_ip || "local")}</td>
        <td><code>${esc(a.rule_or_model)}</code></td>
        <td><span class="tag tag-${esc(a.severity)}">${esc(a.status)}</span></td>
      </tr>
    `).join("") || `<tr><td colspan="5">Zero open alerts — environment clean</td></tr>`;
  }

  function renderWifiCharts(aps, events) {
    const topAps = aps.slice(0, 6);
    const W = 240, H = 170;
    const curves = topAps.map((ap, i) => {
      const amp = Math.max(15, Math.min(70, Number(ap.signal_percent || 45) * 0.65));
      const yBase = 135 - i * 16;
      const col = ap.trusted ? "#10b981" : (String(ap.encryption).toUpperCase().includes("OPEN") ? "#ef4444" : "#38bdf8");
      return `<path d="M10 ${yBase} Q 80 ${yBase - amp}, 130 ${yBase - amp * 0.4} T 230 ${yBase}" fill="none" stroke="${col}" stroke-width="2" stroke-opacity="0.85"/>`;
    }).join("");
    el("wifi-spectrum-svg").innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">${curves || '<text x="20" y="90" fill="currentColor" fill-opacity="0.5">Click Scan Nearby Wi-Fi</text>'}</svg>`;

    const tx = 210, ty = 95;
    const apNodes = topAps.map((ap, i) => {
      const ang = (i / Math.max(1, topAps.length)) * Math.PI * 2 - Math.PI / 2;
      const nx = tx + Math.cos(ang) * 110;
      const ny = ty + Math.sin(ang) * 58;
      const warn = !ap.trusted || String(ap.encryption).toUpperCase().includes("OPEN");
      return `
        <line x1="${tx}" y1="${ty}" x2="${nx.toFixed(1)}" y2="${ny.toFixed(1)}" stroke="${warn ? "#f59e0b" : "#38bdf8"}" stroke-width="1.8" stroke-opacity="0.55"/>
        <circle cx="${nx.toFixed(1)}" cy="${ny.toFixed(1)}" r="11" fill="${ap.trusted ? "#047857" : (warn ? "#b45309" : "#1d4ed8")}"/>
        <text x="${nx.toFixed(1)}" y="${(ny + 20).toFixed(1)}" text-anchor="middle" fill="currentColor" font-size="9">${esc((ap.ssid || "AP").slice(0, 14))}</text>`;
    }).join("");
    el("wifi-topology-svg").innerHTML = `
      <svg viewBox="0 0 420 190" width="420" height="190">
        ${apNodes}
        <circle cx="${tx}" cy="${ty}" r="18" fill="#1e88e5" stroke="#38bdf8" stroke-width="2"/>
        <text x="${tx}" y="${ty + 3.5}" text-anchor="middle" fill="#fff" font-size="9" font-weight="700">SENSOR</text>
      </svg>`;

    const wifiEvs = events.filter((e) => (e.event_type || "").startsWith("wifi_"));
    el("wifi-vol-svg").innerHTML = `<svg viewBox="0 0 140 46" width="140" height="46"><polyline points="5,38 35,30 65,34 95,18 135,12" fill="none" stroke="#38bdf8" stroke-width="2.2"/><text x="8" y="14" fill="currentColor" font-size="11" font-weight="700">${aps.length} APs</text></svg>`;
    el("wifi-atk-svg").innerHTML = `<svg viewBox="0 0 140 46" width="140" height="46"><polyline points="5,40 40,36 70,${wifiEvs.length ? 16 : 38} 135,${wifiEvs.length ? 12 : 40}" fill="none" stroke="#ef4444" stroke-width="2.2"/><text x="8" y="14" fill="currentColor" font-size="11" font-weight="700">${wifiEvs.length} Alerts</text></svg>`;
    const openCnt = aps.filter((a) => String(a.encryption).toUpperCase().includes("OPEN")).length;
    el("wifi-enc-svg").innerHTML = `<svg viewBox="0 0 140 46" width="140" height="46"><text x="8" y="20" fill="#10b981" font-size="11" font-weight="700">Encrypted: ${aps.length - openCnt}</text><text x="8" y="38" fill="#ef4444" font-size="11" font-weight="700">Open/Weak: ${openCnt}</text></svg>`;
  }

  function renderFlowProbeVisuals(netSummary, liveNet) {
    const protos = netSummary.protocols || [];
    const conns = liveNet.connections || [];
    el("net-flow-chart").innerHTML = `
      <svg viewBox="0 0 540 155" width="540" height="155">
        <path d="M 10 120 C 90 45, 160 135, 250 70 C 330 20, 420 110, 530 40" fill="none" stroke="#10b981" stroke-width="2.5"/>
        <path d="M 10 130 C 110 85, 190 120, 290 95 C 380 75, 450 115, 530 78" fill="none" stroke="#38bdf8" stroke-width="2"/>
        <line x1="10" y1="140" x2="530" y2="140" stroke="currentColor" stroke-opacity="0.16"/>
      </svg>`;

    const cells = [];
    for (let i = 0; i < 64; i++) {
      const c = conns[i];
      const cls = !c ? "" : (c.status === "LISTEN" ? "active" : (c.remote_port === 4444 ? "alert" : "busy"));
      cells.push(`<span class="hex-cell ${cls}" title="${esc(c ? `${c.local} -> ${c.remote_ip}:${c.remote_port}` : "idle")}"></span>`);
    }
    el("net-hex-grid").innerHTML = cells.join("");

    const bubColors = ["#2563eb", "#10b981", "#a855f7", "#ef4444", "#0284c7"];
    const items = protos.length ? protos.slice(0, 5) : [{ protocol: "TCP", packets: conns.length || 1 }];
    const bubSvg = items.map((p, idx) => {
      const x = 48 + idx * 54, y = 72 + (idx % 2 ? -18 : 16), rad = Math.max(16, Math.min(34, 16 + Math.sqrt(p.packets || 1) * 1.4));
      return `<circle cx="${x}" cy="${y}" r="${rad.toFixed(1)}" fill="${bubColors[idx % bubColors.length]}" fill-opacity="0.82"/><text x="${x}" y="${y + 3}" text-anchor="middle" fill="#fff" font-size="9" font-weight="700">${esc(p.protocol)}</text>`;
    }).join("");
    el("net-bubbles-svg").innerHTML = `<svg viewBox="0 0 320 140" width="320" height="140">${bubSvg}</svg>`;
  }

  function renderEndpoints() {
    const { devices = [], pendingSeats = [], agents = [] } = state.lastData;
    const agentMap = Object.fromEntries(agents.map((a) => [a.agent_id, a]));
    const q = (el("ep-search")?.value || el("global-search")?.value || "").trim().toLowerCase();
    const wantOn = el("flt-online")?.checked ?? true;
    const wantOff = el("flt-offline")?.checked ?? true;
    const wantAtt = el("flt-attention")?.checked ?? false;
    const wantWin = el("flt-win")?.checked ?? true;
    const wantLin = el("flt-linux")?.checked ?? true;
    const roleFlt = el("flt-role")?.value || "all";

    const filtered = devices.filter((d) => {
      const ag = agentMap[d.device_id] || {};
      const online = d.status === "online" && ag.status !== "revoked";
      if (online && !wantOn) return false;
      if (!online && !wantOff) return false;
      if (wantAtt && Number(d.cpu_percent || 0) < 75) return false;
      const isWin = String(d.os_name || "").toLowerCase().includes("win");
      if (isWin && !wantWin) return false;
      if (!isWin && !wantLin) return false;
      if (roleFlt !== "all" && ag.agent_type !== roleFlt) return false;
      if (q && !`${d.device_id} ${d.hostname} ${d.os_name} ${d.ip_address || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });

    el("devices-tbody").innerHTML = filtered.map((d) => `
      <tr class="js-select-device" data-id="${esc(d.device_id)}">
        <td><span class="tag ${d.status === "online" ? "tag-good" : "tag-high"}">${esc(d.status)}</span></td>
        <td>${String(d.os_name || "").toLowerCase().includes("win") ? "Windows" : "Linux"}</td>
        <th>${esc(d.hostname)}</th>
        <td>${Number(d.cpu_percent || 0) >= 75 ? "High CPU" : "Healthy"}</td>
        <td>${esc(d.ip_address || "")}</td>
        <td>${esc(d.cpu_percent)}% / ${esc(d.memory_percent)}%</td>
        <td>${esc((d.last_seen || "").slice(0, 19))}</td>
        <td><button type="button" class="btn btn-danger btn-sm js-revoke-agent" data-id="${esc(d.device_id)}">Disconnect</button></td>
      </tr>
    `).join("") || `<tr><td colspan="8">No verified hosts yet — open 'Add Verified Host / VirtualBox' above to connect your first machine.</td></tr>`;

    el("pending-seats-tbody").innerHTML = pendingSeats.map((p) => `
      <tr>
        <th>${esc(p.agent_id)}</th>
        <td>${esc(p.hostname)}</td>
        <td>${esc(p.os_name)}</td>
        <td>${esc(p.ip_address || "")}</td>
        <td><span class="tag">${esc(p.status)}</span></td>
        <td class="row-actions">
          <button type="button" class="btn btn-good btn-sm js-approve-seat" data-id="${esc(p.agent_id)}">Grant Permission</button>
          <button type="button" class="btn btn-danger btn-sm js-deny-seat" data-id="${esc(p.agent_id)}">Deny</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="6">No remote machines currently awaiting permission.</td></tr>`;
  }

  async function refreshAll() {
    if (!state.token) return;
    const [
      overview, devices, pendingSeats, agents, events, alerts, ipsStatus,
      discovered, liveNet, netSummary, nearbyWifi, approvedAps, rules,
      mlStatus, incidents, integrity, commands, reports, audits,
    ] = await Promise.all([
      apiFetch("/api/v1/overview"),
      apiFetch("/api/v1/devices"),
      apiFetch("/api/v1/agents/pending"),
      apiFetch("/api/v1/agents"),
      apiFetch("/api/v1/events?limit=60"),
      apiFetch("/api/v1/alerts?limit=120"),
      apiFetch("/api/v1/ips/status"),
      apiFetch("/api/v1/network/discovered-hosts"),
      apiFetch("/api/v1/network/live"),
      apiFetch("/api/v1/network/summary"),
      apiFetch("/api/v1/wireless/nearby"),
      apiFetch("/api/v1/wireless/approved-aps"),
      apiFetch("/api/v1/detection/rules"),
      apiFetch("/api/v1/detection/ml-status"),
      apiFetch("/api/v1/incidents"),
      apiFetch("/api/v1/integrity/summary"),
      apiFetch("/api/v1/commands"),
      apiFetch("/api/v1/reports/history"),
      apiFetch("/api/v1/audit-logs"),
    ]);

    const users = state.role === "admin" ? await apiFetch("/api/v1/auth/users") : [];
    state.lastData = { overview, devices, pendingSeats, agents, events, alerts, ipsStatus, discovered, liveNet, netSummary, nearbyWifi, approvedAps, rules, mlStatus, incidents, integrity, commands, reports, audits, users };
    const q = (el("global-search")?.value || "").trim().toLowerCase();

    // Header & Sidebar Badges
    const openAlerts = overview.open_alerts ?? 0;
    const pendingCount = pendingSeats.filter((p) => p.status === "pending").length;
    el("topbar-alert-num").textContent = openAlerts;
    el("pending-tab-num").textContent = pendingCount;
    el("seat-badge").hidden = pendingCount === 0;
    el("seat-badge").textContent = pendingCount;
    el("alert-badge").hidden = openAlerts === 0;
    el("alert-badge").textContent = openAlerts;
    el("inc-badge").hidden = (overview.open_incidents || 0) === 0;
    el("inc-badge").textContent = overview.open_incidents || 0;

    el("health-dot").classList.toggle("dot-warn", openAlerts > 0);
    el("health-box").style.color = openAlerts > 0 ? "var(--danger)" : "var(--good)";
    el("health-title").textContent = openAlerts > 0 ? `${openAlerts} Active Threat(s)` : "System Healthy";
    el("health-sub").textContent = openAlerts > 0 ? `IPS Policy: ${overview.ips_policy}` : "All sensors operational";

    // Render BOTH Dual-Theme Dashboards cleanly
    renderLightDashboard(state.lastData);
    renderDarkDashboard(state.lastData);

    // Verified Hosts & Connect Wizard
    renderEndpoints();
    renderConnectWizard();
    const lanIf = (overview.hub_interfaces || []).find((x) => x.kind === "wifi" || x.kind === "lan");
    if (el("set-lan-url")) el("set-lan-url").textContent = lanIf ? lanIf.url : state.hubUrl;

    // Networks & Flow Probe
    const lanHosts = discovered.hosts || [];
    const ifaces = Object.values(liveNet.interfaces || {});
    const totalRx = ifaces.reduce((s, x) => s + (x.bytes_recv || 0), 0);
    const totalTx = ifaces.reduce((s, x) => s + (x.bytes_sent || 0), 0);
    el("net-kpi-bytes").textContent = fmtBytes(netSummary.total_bytes || totalRx + totalTx);
    el("net-kpi-pkts").textContent = netSummary.total_packets || 0;
    el("net-kpi-hosts").textContent = lanHosts.length;
    el("net-kpi-socks").textContent = (liveNet.connections || []).length;
    const arpAnom = liveNet.arp_anomalies || [];
    el("net-kpi-arp").textContent = arpAnom.length;
    el("arp-status-text").textContent = arpAnom.length ? `ARP Conflict: ${JSON.stringify(arpAnom)}` : "ARP Cache Verified Clean";
    renderFlowProbeVisuals(netSummary, liveNet);
    el("net-proto-tbody").innerHTML = (netSummary.protocols || []).map((p) => `<tr><th>${esc(p.protocol)}</th><td>${esc(p.packets)}</td></tr>`).join("") || `<tr><td colspan="2">No protocol flow rows yet</td></tr>`;
    el("lan-hosts-tbody").innerHTML = lanHosts.filter((h) => !q || `${h.ip_address} ${h.mac_address} ${h.hostname}`.toLowerCase().includes(q)).map((h) => `
      <tr>
        <th>${esc(h.ip_address)}</th><td><code>${esc(h.mac_address)}</code></td><td>${esc(h.hostname)}</td><td>${esc(h.device_kind)}</td><td>${esc(h.interface)}</td>
        <td>${h.is_gateway ? "Gateway" : `<button type="button" class="btn btn-danger btn-sm js-block-ip" data-ip="${esc(h.ip_address)}" data-dev="lan-discovery">Block IP</button>`}</td>
      </tr>
    `).join("") || `<tr><td colspan="6">Click Scan LAN &amp; VMs Now.</td></tr>`;
    el("live-conns-tbody").innerHTML = (liveNet.connections || []).slice(0, 40).map((c) => `<tr><th>${esc(c.local)}</th><td>${esc(c.remote_ip || "-")}</td><td>${esc(c.remote_port ?? "-")}</td><td>${esc(c.status)}</td><td>${esc(c.pid ?? "-")}</td></tr>`).join("") || `<tr><td colspan="5">No live sockets sampled.</td></tr>`;

    // Wireless Security
    el("wifi-topo-summary").textContent = `${nearbyWifi.length} Access Point(s) in range`;
    el("wifi-top-rssi").textContent = nearbyWifi.length ? `${Math.max(...nearbyWifi.map((a) => a.signal_dbm || -90))} dBm` : "- dBm";
    const hasWifiThreat = alerts.some((a) => a.status === "open" && String(a.rule_or_model || "").startsWith("R00"));
    el("tl-low").classList.toggle("on", !hasWifiThreat);
    el("tl-med").classList.toggle("on", hasWifiThreat && openAlerts <= 2);
    el("tl-high").classList.toggle("on", hasWifiThreat && openAlerts > 2);
    el("wifi-status-callout").textContent = hasWifiThreat ? "WIRELESS THREAT ALERT DETECTED" : "Airspace baseline clear";
    renderWifiCharts(nearbyWifi, events);
    el("approved-aps-tbody").innerHTML = approvedAps.map((ap) => `<tr><th>${esc(ap.ssid)}</th><td><code>${esc(ap.bssid)}</code></td><td><button type="button" class="btn btn-danger btn-sm js-del-ap" data-id="${esc(ap.ap_id)}">Remove</button></td></tr>`).join("") || `<tr><td colspan="3">No approved APs yet.</td></tr>`;
    el("wifi-nearby-tbody").innerHTML = nearbyWifi.map((ap) => `
      <tr>
        <th>${esc(ap.ssid)} ${ap.in_use ? "<span class='tag tag-good'>In Use</span>" : ""}</th>
        <td><code>${esc(ap.bssid)}</code></td><td>${esc(ap.channel)}</td><td>${esc(ap.signal_percent)}% (${esc(ap.signal_dbm)} dBm)</td>
        <td>${esc(ap.encryption)}</td><td>${ap.trusted ? "<span class='tag tag-good'>Trusted</span>" : "Unlisted"}</td>
        <td>${ap.trusted ? "-" : `<button type="button" class="btn btn-secondary btn-sm js-trust-ap" data-ssid="${esc(ap.ssid)}" data-bssid="${esc(ap.bssid)}" data-enc="${esc(ap.encryption)}">Trust Router</button>`}</td>
      </tr>
    `).join("") || `<tr><td colspan="7">Click Scan Nearby Wi-Fi.</td></tr>`;

    // IPS Policy & Blocks
    el("ips-policy-select").value = ipsStatus.policy || "balanced_auto_prevent";
    el("ips-actions-tbody").innerHTML = (ipsStatus.history || []).map((act) => `
      <tr><td>${esc((act.created_at || "").slice(11, 19))}</td><th>${esc(act.target_value)}</th><td>${esc(act.action)}</td><td>${esc(act.mode)}</td>
      <td><span class="tag ${act.status === "rolled_back" ? "" : "tag-critical"}">${esc(act.status)}</span></td><td>${esc(act.reason)}</td>
      <td>${act.status !== "rolled_back" ? `<button type="button" class="btn btn-secondary btn-sm js-unblock" data-id="${esc(act.action_id)}">Unblock</button>` : "Released"}</td></tr>
    `).join("") || `<tr><td colspan="7">No prevention actions recorded.</td></tr>`;
    el("baselines-tbody").innerHTML = (ipsStatus.baselines || []).map((b) => `<tr><td>${esc(b.scope)}</td><td>${esc(b.device_id)}</td><th>${esc(b.pattern_key)}</th><td>${esc(b.created_by)}</td><td><button type="button" class="btn btn-danger btn-sm js-del-baseline" data-id="${esc(b.baseline_id)}">Remove</button></td></tr>`).join("") || `<tr><td colspan="5">No trusted baselines added.</td></tr>`;

    // Threat Rules & Alerts
    el("det-mode-select").value = mlStatus.detection_mode || overview.detection_mode || "hybrid";
    el("rules-tbody").innerHTML = rules.map((r) => `
      <tr><th><code>${esc(r.rule_id)}</code></th><td>${esc(r.name)}</td><td><span class="tag tag-${esc(r.severity)}">${esc(r.severity)}</span></td><td>${esc(r.threshold ?? "-")}</td><td>${r.enabled ? "Enabled" : "Disabled"}</td>
      <td><button type="button" class="btn btn-secondary btn-sm js-toggle-rule" data-id="${esc(r.rule_id)}" data-en="${!r.enabled}">${r.enabled ? "Disable" : "Enable"}</button></td></tr>
    `).join("");

    el("alerts-tbody").innerHTML = alerts.filter((a) => !q || `${a.title} ${a.source_ip} ${a.rule_or_model}`.toLowerCase().includes(q)).map((a) => `
      <tr>
        <td><span class="tag">${esc(a.status)}</span></td><th>${esc(a.title)}</th><td>${esc(a.source_ip || "-")}</td><td><code>${esc(a.rule_or_model)}</code></td>
        <td>${esc(a.confidence)}</td><td><span class="tag tag-${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td class="row-actions">
          <button type="button" class="btn btn-good btn-sm js-fp" data-id="${esc(a.alert_id)}">Mark Safe (FP)</button>
          <button type="button" class="btn btn-danger btn-sm js-tp" data-id="${esc(a.alert_id)}">Confirm &amp; Block</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="7">No alerts matching filter.</td></tr>`;

    // AI & Progressive Learning
    const prog = ipsStatus.progressive || {};
    const lastEval = mlStatus.last_evaluation || {};
    el("progressive-stats-line").textContent = `Model ${mlStatus.model_version || "v1.0.0"} (${mlStatus.dataset_provenance || ""}) | Baselined devices: ${prog.devices_tracked || 0} | Noise suppressed: ${prog.suppressed_noise_events || 0} | FP learned: ${prog.feedback_false_positives || 0}`;
    el("ml-acc").textContent = lastEval.accuracy != null ? `${(lastEval.accuracy * 100).toFixed(1)}%` : "-";
    el("ml-prec").textContent = lastEval.precision != null ? `${(lastEval.precision * 100).toFixed(1)}%` : "-";
    el("ml-rec").textContent = lastEval.recall != null ? `${(lastEval.recall * 100).toFixed(1)}%` : "-";
    el("ml-fpr").textContent = lastEval.false_positive_rate != null ? `${(lastEval.false_positive_rate * 100).toFixed(2)}%` : "-";
    const mlPreds = await apiFetch("/api/v1/ml/predictions");
    el("ml-preds-tbody").innerHTML = mlPreds.slice(0, 20).map((p) => `<tr><td>${esc((p.timestamp || "").slice(11, 19))}</td><th>${esc(p.device_id)}</th><td>${esc(p.event_type)}</td><td>${esc(p.rf_probability)}</td><td>${esc(p.if_anomaly_score)}</td><td>${p.flagged ? "<span class='tag tag-high'>Flagged</span>" : "Normal"}</td></tr>`).join("") || `<tr><td colspan="6">Waiting for telemetry scoring.</td></tr>`;

    // Incidents War Room
    const openInc = incidents.find((i) => i.status !== "resolved" && i.status !== "closed") || incidents[0] || null;
    if (openInc && !state.selectedIncidentId) state.selectedIncidentId = openInc.incident_id;
    const activeInc = incidents.find((i) => i.incident_id === state.selectedIncidentId) || openInc;
    const banner = el("inc-banner");
    if (activeInc && activeInc.status !== "resolved" && activeInc.status !== "closed") {
      banner.className = "inc-banner inc-banner-crit";
      el("inc-banner-title").textContent = `ACTIVE INCIDENT: ${activeInc.title}`;
      el("inc-banner-meta").textContent = `Severity: ${activeInc.severity.toUpperCase()} | Status: ${activeInc.status.toUpperCase()}`;
      el("inc-banner-right").textContent = `Affected Assets: ${(activeInc.affected_devices || []).length}`;
    } else {
      banner.className = "inc-banner inc-banner-calm";
      el("inc-banner-title").textContent = "NO ACTIVE CRITICAL INCIDENTS";
      el("inc-banner-meta").textContent = "Correlated queues operational";
      el("inc-banner-right").textContent = "Affected Assets: 0";
    }
    el("chain-1").className = activeInc ? "step done" : "step";
    el("chain-2").className = activeInc && activeInc.status !== "open" ? "step done" : (activeInc ? "step warn" : "step");
    el("chain-3").className = activeInc && ["contained", "resolved", "closed"].includes(activeInc.status) ? "step done" : "step";
    el("chain-4").className = activeInc && ["resolved", "closed"].includes(activeInc.status) ? "step done" : "step";

    el("war-feed").innerHTML = alerts.slice(0, 6).map((a) => `<div class="feed-item"><div><strong>${esc(a.title)}</strong><small>${esc(a.device_id)} - ${esc(a.source_ip || "local")}</small></div><span class="tag tag-${esc(a.severity)}">${esc(a.severity)}</span></div>`).join("") || `<p class="muted">No malicious activity stream.</p>`;
    el("incidents-tbody").innerHTML = incidents.map((i) => `<tr class="js-sel-inc" data-id="${esc(i.incident_id)}"><th>${esc(i.title)}</th><td><span class="tag tag-${esc(i.severity)}">${esc(i.severity)}</span></td><td>${esc(i.status)}</td><td>${esc((i.affected_devices || []).join(", "))}</td><td>${esc((i.source_ips || []).join(", "))}</td></tr>`).join("") || `<tr><td colspan="5">No incidents recorded.</td></tr>`;

    if (activeInc) {
      const notes = await apiFetch(`/api/v1/incidents/${activeInc.incident_id}/notes`);
      el("soc-notes-list").innerHTML = notes.map((n) => `<div class="feed-item"><div><strong>${esc(n.author)}</strong><small>${esc(n.note)}</small></div><small>${esc((n.created_at || "").slice(11, 19))}</small></div>`).join("") || `<p class="muted">No notes for this incident yet.</p>`;
    }

    // Integrity
    const counts = integrity.counts_by_status || {};
    el("int-verified").textContent = counts.verified || overview.verified_events || 0;
    el("int-rejected").textContent = overview.rejected_events || 0;
    el("int-fim").textContent = (integrity.fim_events || []).length;
    el("int-rejected-tbody").innerHTML = (integrity.rejected_events || []).map((r) => `<tr><td>${esc((r.received_at || "").slice(11, 19))}</td><th>${esc(r.agent_id)}</th><td>${esc(r.event_type)}</td><td><span class="tag tag-high">${esc(r.verification_status)}</span></td><td>${esc(r.verification_reason)}</td></tr>`).join("") || `<tr><td colspan="5">Zero tampered events detected.</td></tr>`;
    el("int-fim-tbody").innerHTML = (integrity.fim_events || []).map((f) => `<tr><td>${esc((f.received_at || "").slice(11, 19))}</td><th>${esc(f.device_id)}</th><td><code>${esc(JSON.stringify(f.payload).slice(0, 80))}</code></td><td>${esc(f.verification_status)}</td></tr>`).join("") || `<tr><td colspan="4">No FIM changes triggered.</td></tr>`;

    // Remote Commands, Reports, Audits, Users
    const cmdSel = el("cmd-agent-select");
    const prevSel = cmdSel.value;
    cmdSel.innerHTML = agents.filter((a) => a.status === "active").map((a) => `<option value="${esc(a.agent_id)}">${esc(a.hostname)} (${esc(a.agent_id)})</option>`).join("");
    if (prevSel) cmdSel.value = prevSel;
    el("commands-tbody").innerHTML = commands.slice(0, 30).map((c) => `<tr><td>${esc((c.created_at || "").slice(11, 19))}</td><th>${esc(c.agent_id)}</th><td>${esc(c.action)}</td><td>${esc(c.status)}</td><td>${esc(c.issued_by)}</td><td><code>${esc(JSON.stringify(c.result || "").slice(0, 60))}</code></td></tr>`).join("") || `<tr><td colspan="6">No commands queued.</td></tr>`;

    el("reports-tbody").innerHTML = reports.map((r) => `
      <tr>
        <td>${esc((r.created_at || "").slice(0, 19))}</td><th>${esc(r.domain)}</th><td>${esc(String(r.format).toUpperCase())}</td>
        <td><code>${esc((r.file_path || "").split("/").pop())}</code></td><td><code>${esc((r.sha256 || "").slice(0, 14))}</code></td>
        <td><button type="button" class="btn btn-secondary btn-sm js-dl-report" data-id="${esc(r.report_id)}" data-name="${esc((r.file_path || "report").split("/").pop())}">Download</button></td>
      </tr>
    `).join("") || `<tr><td colspan="6">No reports exported yet.</td></tr>`;

    el("audits-tbody").innerHTML = audits.slice(0, 30).map((a) => `<tr><td>${esc((a.created_at || "").slice(11, 19))}</td><th>${esc(a.actor_username)}</th><td>${esc(a.actor_role)}</td><td>${esc(a.action)}</td><td>${esc(a.target_type)}:${esc(a.target_id || "")}</td></tr>`).join("");
    el("users-tbody").innerHTML = users.map((u) => `
      <tr>
        <th>${esc(u.username)}</th>
        <td>
          <select class="js-user-role-sel" data-id="${esc(u.user_id)}" ${u.username === state.username ? "disabled" : ""}>
            <option value="viewer" ${u.role === "viewer" ? "selected" : ""}>viewer</option>
            <option value="analyst" ${u.role === "analyst" ? "selected" : ""}>analyst</option>
            <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
          </select>
        </td>
        <td>${u.is_active ? "Active" : "Disabled"}</td>
        <td><button type="button" class="btn btn-secondary btn-sm js-toggle-user" data-id="${esc(u.user_id)}" data-active="${u.is_active}">${u.is_active ? "Disable" : "Enable"}</button></td>
      </tr>
    `).join("") || `<tr><td colspan="4">${state.role === "admin" ? "No users" : "Admin role required."}</td></tr>`;
  }

  // Click Delegation & Role Selector Change
  document.addEventListener("change", async (e) => {
    const sel = e.target.closest(".js-user-role-sel");
    if (!sel) return;
    try {
      await apiFetch(`/api/v1/auth/users/${sel.dataset.id}`, { method: "PATCH", body: JSON.stringify({ role: sel.value }) });
      toast(`Updated user role to ${sel.value}.`);
      await refreshAll();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.addEventListener("click", async (e) => {
    const devRow = e.target.closest("tr.js-select-device");
    if (devRow && !e.target.closest("button")) {
      state.selectedDeviceId = devRow.dataset.id;
      try {
        const d = await apiFetch(`/api/v1/devices/${state.selectedDeviceId}`);
        const dev = d.device || {};
        el("ep-inspector-text").textContent = `${dev.hostname} (${dev.os_name}) | IP ${dev.ip_address || "-"} | CPU ${dev.cpu_percent}% | RAM ${dev.memory_percent}% | Recent Events: ${(d.recent_events || []).length} | Alerts: ${(d.alerts || []).length}`;
      } catch (_) {}
      return;
    }
    const incRow = e.target.closest("tr.js-sel-inc");
    if (incRow) { state.selectedIncidentId = incRow.dataset.id; refreshAll().catch(() => {}); return; }

    const btn = e.target.closest("button");
    if (!btn) return;
    try {
      if (btn.classList.contains("js-approve-seat")) {
        await apiFetch(`/api/v1/agents/${btn.dataset.id}/approve`, { method: "POST" });
        toast(`Granted seat permission to ${btn.dataset.id}.`);
      } else if (btn.classList.contains("js-deny-seat")) {
        await apiFetch(`/api/v1/agents/${btn.dataset.id}/deny`, { method: "POST" });
        toast(`Denied seat permission for ${btn.dataset.id}.`);
      } else if (btn.classList.contains("js-revoke-agent")) {
        await apiFetch(`/api/v1/agents/${btn.dataset.id}/revoke`, { method: "POST" });
        toast(`Disconnected agent ${btn.dataset.id}.`);
      } else if (btn.classList.contains("js-fp")) {
        const res = await apiFetch(`/api/v1/alerts/${btn.dataset.id}/feedback`, { method: "POST", body: JSON.stringify({ label: "false_positive", notes: "Marked safe from Control Centre" }) });
        toast(`Learned false positive. Noise suppressed (Model ${res.ml_update?.model_version || "updated"}).`);
      } else if (btn.classList.contains("js-tp")) {
        await apiFetch(`/api/v1/alerts/${btn.dataset.id}/feedback`, { method: "POST", body: JSON.stringify({ label: "confirmed_intrusion", notes: "Confirmed by analyst" }) });
        toast("Confirmed attack & applied active IPS containment.");
      } else if (btn.classList.contains("js-block-ip")) {
        await apiFetch("/api/v1/ips/block-ip", { method: "POST", body: JSON.stringify({ ip_address: btn.dataset.ip, device_id: btn.dataset.dev || "lan", reason: "Manual IPS block" }) });
        toast(`Blocked ${btn.dataset.ip}.`);
      } else if (btn.classList.contains("js-unblock")) {
        await apiFetch(`/api/v1/ips/actions/${btn.dataset.id}/unblock`, { method: "POST" });
        toast("Released IPS block.");
      } else if (btn.classList.contains("js-del-baseline")) {
        await apiFetch(`/api/v1/ips/baselines/${btn.dataset.id}`, { method: "DELETE" });
        toast("Removed baseline entry.");
      } else if (btn.classList.contains("js-trust-ap")) {
        await apiFetch("/api/v1/wireless/approved-aps", { method: "POST", body: JSON.stringify({ ssid: btn.dataset.ssid, bssid: btn.dataset.bssid, encryption: btn.dataset.enc || "WPA2-PSK" }) });
        toast(`Approved Wi-Fi AP ${btn.dataset.ssid}.`);
      } else if (btn.classList.contains("js-del-ap")) {
        await apiFetch(`/api/v1/wireless/approved-aps/${btn.dataset.id}`, { method: "DELETE" });
        toast("Removed approved AP.");
      } else if (btn.classList.contains("js-toggle-rule")) {
        await apiFetch(`/api/v1/detection/rules/${btn.dataset.id}/toggle?enabled=${btn.dataset.en}`, { method: "POST" });
        toast(`Updated rule ${btn.dataset.id}.`);
      } else if (btn.classList.contains("js-toggle-user")) {
        await apiFetch(`/api/v1/auth/users/${btn.dataset.id}`, { method: "PATCH", body: JSON.stringify({ is_active: btn.dataset.active !== "true" }) });
        toast("Updated user account state.");
      } else if (btn.classList.contains("js-dl-report")) {
        const res = await downloadWithAuth(`/api/v1/reports/download/${btn.dataset.id}`, btn.dataset.name || "report");
        toast(res.canceled ? "Download canceled." : `Saved report to ${res.filePath}`);
        return;
      } else return;
      await refreshAll();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Safe Action Handlers across all Dashboard & Module Buttons
  const doNetScan = runAction(async (jump) => {
    if (jump) switchView("networks");
    toast("Scanning local LAN & VirtualBox/VMware hosts...");
    const r = await apiFetch("/api/v1/network/scan-local?active_probe=true", { method: "POST" });
    toast(`Discovered ${r.count} LAN/VM host(s).`);
    await refreshAll();
  });
  const doWifiScan = runAction(async (jump) => {
    if (jump) switchView("wireless");
    toast("Scanning nearby Wi-Fi networks...");
    const r = await apiFetch("/api/v1/wireless/scan-local", { method: "POST" });
    toast(`Found ${r.count} nearby Wi-Fi network(s).`);
    await refreshAll();
  });

  el("mb-scan-net-btn")?.addEventListener("click", () => doNetScan(true));
  el("dv-scan-net-btn")?.addEventListener("click", () => doNetScan(true));
  el("scan-lan-btn")?.addEventListener("click", () => doNetScan(false));
  el("refresh-live-net-btn")?.addEventListener("click", runAction(refreshAll));

  el("mb-scan-wifi-btn")?.addEventListener("click", () => doWifiScan(true));
  el("dv-scan-wifi-btn")?.addEventListener("click", () => doWifiScan(true));
  el("scan-wifi-btn")?.addEventListener("click", () => doWifiScan(false));

  el("mb-add-host-btn")?.addEventListener("click", () => switchView("endpoints", "connect"));
  el("dv-add-host-btn")?.addEventListener("click", () => switchView("endpoints", "connect"));

  el("download-bundle-btn")?.addEventListener("click", runAction(async () => {
    const res = await downloadWithAuth("/api/v1/installer/agent-bundle.zip", "decentraeyes-remote-connector.zip");
    if (!res.canceled) toast(`Saved connector bundle to ${res.filePath}`);
  }));
  el("copy-connect-cmd-btn")?.addEventListener("click", runAction(async () => {
    await navigator.clipboard.writeText(el("connect-cmd-hint").textContent || "");
    toast("Connector command copied to clipboard.");
  }));
  el("ep-export-csv-btn")?.addEventListener("click", runAction(async () => {
    const r = await apiFetch("/api/v1/reports/export", { method: "POST", body: JSON.stringify({ domain: "endpoint_activity", fmt: "csv" }) });
    const res = await downloadWithAuth(`/api/v1/reports/download/${r.report_id}`, "decentraeyes_endpoints.csv");
    toast(res.canceled ? "CSV export canceled." : `Saved Verified Hosts CSV to ${res.filePath}`);
    await refreshAll();
  }));
  el("ep-run-action-btn")?.addEventListener("click", runAction(async () => {
    const devId = state.selectedDeviceId || (state.lastData.devices?.[0]?.device_id);
    const matchingAgent = (state.lastData.agents || []).find((a) => a.agent_id === devId || a.hostname === devId) || (state.lastData.agents || []).find((a) => a.status === "active");
    if (!matchingAgent) return toast("No active registered agent found for this host.", true);
    await apiFetch("/api/v1/commands", { method: "POST", body: JSON.stringify({ agent_id: matchingAgent.agent_id, action: el("ep-action-select").value, confirm_scoped_action: true }) });
    toast(`Dispatched ${el("ep-action-select").value} to ${matchingAgent.agent_id}.`);
    await refreshAll();
  }));

  el("save-ips-policy-btn")?.addEventListener("click", runAction(async () => {
    const r = await apiFetch("/api/v1/ips/policy", { method: "PUT", body: JSON.stringify({ policy: el("ips-policy-select").value }) });
    toast(`IPS Policy updated: ${r.policy}`);
    await refreshAll();
  }));
  el("manual-block-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runAction(async () => {
      await apiFetch("/api/v1/ips/block-ip", { method: "POST", body: JSON.stringify({ ip_address: el("block-ip-input").value.trim(), reason: el("block-reason-input").value.trim() || "Manual block" }) });
      el("block-ip-input").value = "";
      toast("Blocked IP in IPS firewall.");
      await refreshAll();
    })();
  });
  el("add-baseline-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runAction(async () => {
      await apiFetch("/api/v1/ips/baselines", { method: "POST", body: JSON.stringify({ scope: "ip", pattern_key: el("baseline-ip-input").value.trim(), notes: el("baseline-notes-input").value.trim() }) });
      el("baseline-ip-input").value = "";
      toast("Trusted IP baseline added.");
      await refreshAll();
    })();
  });

  el("apply-det-mode-btn")?.addEventListener("click", runAction(async () => {
    await apiFetch("/api/v1/settings", { method: "PUT", body: JSON.stringify({ detection_mode: el("det-mode-select").value }) });
    toast("Detection mode saved.");
    await refreshAll();
  }));
  el("retrain-ml-btn")?.addEventListener("click", runAction(async () => {
    const r = await apiFetch("/api/v1/ml/retrain", { method: "POST", body: JSON.stringify({}) });
    toast(`Retrained ML ensemble (${r.model_version}).`);
    await refreshAll();
  }));

  el("inc-note-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runAction(async () => {
      const id = state.selectedIncidentId || state.lastData.incidents?.[0]?.incident_id;
      if (!id) return toast("No incident selected.", true);
      await apiFetch(`/api/v1/incidents/${id}/notes`, { method: "POST", body: JSON.stringify({ note: el("inc-note-input").value.trim() }) });
      el("inc-note-input").value = "";
      toast("Added SOC note.");
      await refreshAll();
    })();
  });

  async function containCurrentIncident() {
    const inc = state.lastData.incidents?.find((i) => i.incident_id === state.selectedIncidentId) || state.lastData.incidents?.[0];
    if (!inc) return toast("No active incident to contain.", true);
    await apiFetch(`/api/v1/incidents/${inc.incident_id}`, { method: "PATCH", body: JSON.stringify({ status: "contained", notes: "Playbook containment executed" }) });
    for (const ip of (inc.source_ips || [])) {
      try { await apiFetch("/api/v1/ips/block-ip", { method: "POST", body: JSON.stringify({ ip_address: ip, reason: `Contained ${inc.incident_id}` }) }); } catch (_) {}
    }
    toast("Containment playbook executed.");
    await refreshAll();
  }
  async function resolveCurrentIncident() {
    const id = state.selectedIncidentId || state.lastData.incidents?.[0]?.incident_id;
    if (!id) return toast("No incident selected.", true);
    await apiFetch(`/api/v1/incidents/${id}`, { method: "PATCH", body: JSON.stringify({ status: "resolved", resolution_details: "Resolved from War Room" }) });
    toast("Incident marked resolved.");
    await refreshAll();
  }

  el("war-contain-btn")?.addEventListener("click", runAction(containCurrentIncident));
  el("pb-1")?.addEventListener("click", runAction(containCurrentIncident));
  function resolveIncidentAgentId(inc) {
    const cand = inc?.affected_devices?.[0];
    const agents = state.lastData.agents || [];
    const match = agents.find((a) => a.agent_id === cand || a.hostname === cand);
    return (match || agents.find((a) => a.status === "active"))?.agent_id || null;
  }

  el("pb-2")?.addEventListener("click", runAction(async () => {
    const inc = state.lastData.incidents?.find((i) => i.incident_id === state.selectedIncidentId) || state.lastData.incidents?.[0];
    const dev = resolveIncidentAgentId(inc);
    if (!dev) return toast("No active endpoint agent found to isolate.", true);
    await apiFetch("/api/v1/commands", { method: "POST", body: JSON.stringify({ agent_id: dev, action: "isolate_host", confirm_scoped_action: true }) });
    toast(`Queued host isolation for ${dev}.`);
    await refreshAll();
  }));
  el("pb-3")?.addEventListener("click", runAction(async () => {
    const inc = state.lastData.incidents?.find((i) => i.incident_id === state.selectedIncidentId) || state.lastData.incidents?.[0];
    const dev = resolveIncidentAgentId(inc);
    if (!dev) return toast("No active endpoint agent found for snapshot.", true);
    await apiFetch("/api/v1/commands", { method: "POST", body: JSON.stringify({ agent_id: dev, action: "fim_rescan", confirm_scoped_action: true }) });
    toast(`Dispatched forensic FIM snapshot on ${dev}.`);
    await refreshAll();
  }));
  el("pb-4")?.addEventListener("click", runAction(resolveCurrentIncident));
  el("war-resolve-btn")?.addEventListener("click", runAction(resolveCurrentIncident));

  el("run-cmd-btn")?.addEventListener("click", runAction(async () => {
    const aid = el("cmd-agent-select").value;
    if (!aid) return toast("No active agent available.", true);
    await apiFetch("/api/v1/commands", { method: "POST", body: JSON.stringify({ agent_id: aid, action: el("cmd-action-select").value, confirm_scoped_action: true }) });
    toast(`Executed ${el("cmd-action-select").value} on ${aid}.`);
    await refreshAll();
  }));

  el("export-pdf-btn")?.addEventListener("click", runAction(async () => {
    const domain = el("report-domain-select")?.value || "security_overview";
    const r = await apiFetch("/api/v1/reports/export", { method: "POST", body: JSON.stringify({ domain, fmt: "pdf" }) });
    const res = await downloadWithAuth(`/api/v1/reports/download/${r.report_id}`, `decentraeyes_${domain}.pdf`);
    toast(res.canceled ? "PDF save canceled." : `Saved PDF report to ${res.filePath}`);
    await refreshAll();
  }));
  el("export-csv-btn")?.addEventListener("click", runAction(async () => {
    const domain = el("report-domain-select")?.value || "threat_detection";
    const r = await apiFetch("/api/v1/reports/export", { method: "POST", body: JSON.stringify({ domain, fmt: "csv" }) });
    const res = await downloadWithAuth(`/api/v1/reports/download/${r.report_id}`, `decentraeyes_${domain}.csv`);
    toast(res.canceled ? "CSV save canceled." : `Saved CSV report to ${res.filePath}`);
    await refreshAll();
  }));
  el("export-forensics-btn")?.addEventListener("click", runAction(async () => {
    const r = await apiFetch("/api/v1/reports/forensics");
    const jsonBytes = new TextEncoder().encode(JSON.stringify(r, null, 2));
    const res = await saveBytesLocally("decentraeyes_forensic_bundle.json", jsonBytes.buffer, "application/json");
    toast(res.canceled ? "Forensic save canceled." : `Saved Forensic Bundle (${res.filePath}) SHA-256: ${String(r.manifest_sha256 || "").slice(0, 12)}`);
  }));

  el("create-user-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    runAction(async () => {
      await apiFetch("/api/v1/auth/users", {
        method: "POST",
        body: JSON.stringify({ username: el("new-user-name").value.trim(), password: el("new-user-pass").value, role: el("new-user-role").value }),
      });
      el("new-user-name").value = ""; el("new-user-pass").value = "";
      toast("Created user account.");
      await refreshAll();
    })();
  });
})();
