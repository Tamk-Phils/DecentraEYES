(() => {
  const ua = navigator.userAgent.toLowerCase();
  const osKey = ua.includes("win") ? "windows" : (ua.includes("mac") ? "macos" : "linux");
  const osLabel = osKey === "windows" ? "Windows" : (osKey === "macos" ? "macOS" : "Linux");
  const origin = window.location.origin && window.location.origin !== "null" ? window.location.origin : "https://decentraeyes-portal.decentraeyes-hub.workers.dev";

  const detectedEl = document.getElementById("detected-os");
  const primaryBtn = document.getElementById("primary-download-btn");
  const installHint = document.getElementById("install-hint");
  const versionEl = document.getElementById("hero-version");
  const tbody = document.getElementById("installers-tbody");
  const snippetEl = document.getElementById("connect-snippet");
  const dialogEl = document.getElementById("release-dialog");
  const dialogJsonEl = document.getElementById("dialog-json-box");
  const dialogSummaryEl = document.getElementById("dialog-release-summary");

  if (detectedEl) detectedEl.textContent = osLabel;

  const metaTheme = document.querySelector('meta[name="color-scheme"]');
  const themeBtn = document.getElementById("theme-toggle");
  function resolvedDark() {
    if (metaTheme.content === "dark") return true;
    if (metaTheme.content === "light") return false;
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  themeBtn?.addEventListener("click", () => {
    const next = resolvedDark() ? "light" : "dark";
    const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const matchesSystem = (next === "dark" && sysDark) || (next === "light" && !sysDark);
    try {
      if (matchesSystem) localStorage.removeItem("color-scheme");
      else localStorage.setItem("color-scheme", next);
    } catch (_) {}
    metaTheme.content = matchesSystem ? "light dark" : next;
  });

  const verifyBtn = document.getElementById("verify-modal-btn");
  if (verifyBtn && !("commandForElement" in HTMLButtonElement.prototype)) {
    verifyBtn.addEventListener("click", () => dialogEl?.showModal());
  }

  let selectedMode = osKey === "windows" ? "windows-hub" : "linux-hub";
  function renderConnectSnippet() {
    if (!snippetEl) return;
    if (selectedMode === "windows-hub") {
      snippetEl.textContent = `powershell -ExecutionPolicy Bypass -Command "irm '${origin}/api/v1/installer/windows.ps1' -OutFile install_decentraeyes.ps1; .\\install_decentraeyes.ps1"`;
    } else if (selectedMode === "linux-agent") {
      snippetEl.textContent = `curl -fsSL ${origin}/api/v1/installer/linux.sh | bash -s -- http://YOUR_HUB_LAN_IP:8000`;
    } else {
      snippetEl.textContent = `curl -fsSL ${origin}/api/v1/installer/linux.sh | bash`;
    }
  }
  document.querySelectorAll(".tab-cmd").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-cmd").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      selectedMode = btn.dataset.os || "linux-hub";
      renderConnectSnippet();
    });
  });
  renderConnectSnippet();

  document.getElementById("copy-snippet-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(snippetEl?.textContent || "");
      const btn = document.getElementById("copy-snippet-btn");
      if (btn) btn.textContent = "Copied Command";
      setTimeout(() => { if (btn) btn.textContent = "Copy Command"; }, 2000);
    } catch (_) {}
  });

  function formatBytes(b) {
    if (!b) return "—";
    if (b > 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    return `${(b / 1024).toFixed(1)} KB`;
  }

  async function loadReleaseFeed() {
    let data = null;
    try {
      const r = await fetch(`/api/v1/updates/check?current_version=0.0.0&platform=${osKey}`);
      if (r.ok) data = await r.json();
    } catch (_) {}
    if (!data) {
      try {
        const r2 = await fetch("./updates.json");
        if (r2.ok) data = await r2.json();
      } catch (_) {}
    }
    if (!data) return;

    const artifacts = data.artifacts || [];
    const prefArt = artifacts.find((a) => String(a.platform || "").toLowerCase().includes(osKey) && a.size_bytes > 1000000) || artifacts[0];
    const sizeSpan = document.getElementById("detected-size");
    if (sizeSpan && prefArt?.size_bytes) sizeSpan.textContent = `(${formatBytes(prefArt.size_bytes)})`;

    if (versionEl) versionEl.textContent = `v${data.latest_version || "0.2.0"}`;
    if (primaryBtn && data.download_url) primaryBtn.href = data.download_url;
    if (installHint) {
      const sizeText = prefArt?.size_bytes ? `Primary package size: ${formatBytes(prefArt.size_bytes)} | Slim CLI Hub: ~40 MB | Remote Sensor: 164 KB` : "";
      installHint.textContent = `${sizeText}${sizeText && data.release_notes ? " — " : ""}${data.release_notes || ""}`;
    }
    if (dialogSummaryEl) {
      dialogSummaryEl.textContent = `Latest version v${data.latest_version} — installers and GitHub release artifacts with SHA-256 verification.`;
    }
    if (dialogJsonEl) dialogJsonEl.textContent = JSON.stringify(data, null, 2);

    if (tbody) {
      tbody.innerHTML = artifacts.map((a) => `
        <tr>
          <th>${a.filename}</th>
          <td>${a.platform}</td>
          <td>${a.size_label || formatBytes(a.size_bytes)}</td>
          <td><code>${(a.sha256 || "github-release").slice(0, 18)}</code></td>
          <td><a class="btn btn-primary" href="${a.download_url}">Download</a></td>
        </tr>
      `).join("") || `<tr><td colspan="5">Use the GitHub Releases button above.</td></tr>`;
    }
  }

  document.getElementById("refresh-releases-btn")?.addEventListener("click", loadReleaseFeed);
  loadReleaseFeed();
})();
