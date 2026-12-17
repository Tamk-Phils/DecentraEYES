import { APP_JS, INDEX_HTML, STYLES_CSS } from "./assets_data.js";

const LATEST_VERSION = "0.2.0";
const GITHUB_REPO = "https://github.com/Tamk-Phils/DecentraEYES";
const GITHUB_RELEASE_BASE = `${GITHUB_REPO}/releases/latest/download`;

function verTuple(v) {
  return String(v || "0.0.0")
    .replace(/^v/i, "")
    .split(".")
    .map((p) => {
      const m = p.match(/\d+/);
      return m ? Number(m[0]) : 0;
    });
}

function isNewer(latest, current) {
  const a = verTuple(latest);
  const b = verTuple(current);
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const x = a[i] || 0;
    const y = b[i] || 0;
    if (x > y) return true;
    if (x < y) return false;
  }
  return false;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const origin = url.origin;
    const path = url.pathname;

    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (path === "/" || path === "/download") {
      return new Response(INDEX_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=120" },
      });
    }
    if (path === "/styles.css" || path === "/website/styles.css") {
      return new Response(STYLES_CSS, {
        headers: { "Content-Type": "text/css; charset=utf-8", "Cache-Control": "public, max-age=300" },
      });
    }
    if (path === "/app.js" || path === "/website/app.js") {
      return new Response(APP_JS, {
        headers: { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=300" },
      });
    }

    const linuxSh = `#!/usr/bin/env bash
set -euo pipefail
HUB_URL="\${1:-}"
INSTALL_DIR="\${HOME}/.decentraeyes"
echo "=================================================="
echo "  DecentraEYES Installer (Testing Build)"
echo "=================================================="
if [ -n "$HUB_URL" ]; then
  TMP_ZIP="$(mktemp /tmp/decentraeyes-bundle-XXXXXX.zip)"
  TMP_DIR="$(mktemp -d /tmp/decentraeyes-src-XXXXXX)"
  echo "Connecting this machine as a Verified Host -> Hub: $HUB_URL"
  if curl -fsSL "$HUB_URL/api/v1/installer/agent-bundle.zip" -o "$TMP_ZIP" 2>/dev/null; then
    python3 -m zipfile -e "$TMP_ZIP" "$TMP_DIR"
    chmod +x "$TMP_DIR/connect_linux.sh"
    exec "$TMP_DIR/connect_linux.sh"
  else
    mkdir -p "$INSTALL_DIR"
    curl -fsSL "${GITHUB_REPO}/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP_DIR"
    SRC_DIR="$(find "$TMP_DIR" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
    python3 -m venv "$INSTALL_DIR/venv" || true
    "$INSTALL_DIR/venv/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
    "$INSTALL_DIR/venv/bin/pip" install "$SRC_DIR"
    exec "$INSTALL_DIR/venv/bin/decentraeyes-connect" --hub "$HUB_URL"
  fi
else
  echo "=================================================="
  echo "  Installing DecentraEYES Hub (~40 MB Python core)"
  echo "=================================================="
  mkdir -p "$INSTALL_DIR"
  TMP_DIR="$(mktemp -d /tmp/decentraeyes-hub-XXXXXX)"
  curl -fsSL "${GITHUB_REPO}/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP_DIR"
  SRC_DIR="$(find "$TMP_DIR" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
  rm -rf "$INSTALL_DIR/app" && mv "$SRC_DIR" "$INSTALL_DIR/app"
  python3 -m venv --system-site-packages "$INSTALL_DIR/venv" 2>/dev/null || python3 -m venv "$INSTALL_DIR/venv"
  "$INSTALL_DIR/venv/bin/pip" install -q --upgrade pip >/dev/null 2>&1 || true
  "$INSTALL_DIR/venv/bin/pip" install -e "$INSTALL_DIR/app"
  if command -v npm >/dev/null 2>&1 && [ ! -x "$INSTALL_DIR/app/electron-app/node_modules/.bin/electron" ]; then
    echo "Installing standalone Electron Desktop runtime..."
    npm --prefix "$INSTALL_DIR/app/electron-app" install --no-audit --no-fund
  fi
  echo "Installed! Launching standalone DecentraEYES Desktop App..."
  exec "$INSTALL_DIR/venv/bin/python" "$INSTALL_DIR/app/run_decentraeyes.py" --lan
fi
`;

    const winPs1 = `param([string]$HubUrl = "")
$ErrorActionPreference = "Stop"
$InstallDir = Join-Path $env:USERPROFILE ".decentraeyes"
Write-Host "DecentraEYES Installer (v${LATEST_VERSION})"
if ($HubUrl -ne "") {
  $zip = Join-Path $env:TEMP "decentraeyes-bundle.zip"
  $dst = Join-Path $env:TEMP "decentraeyes-bundle"
  Invoke-WebRequest -Uri "$HubUrl/api/v1/installer/agent-bundle.zip" -OutFile $zip
  Expand-Archive -Path $zip -DestinationPath $dst -Force
  Set-Location $dst
  cmd /c connect_windows.bat
} else {
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  $zip = Join-Path $env:TEMP "decentraeyes-main.zip"
  Invoke-WebRequest -Uri "${GITHUB_REPO}/archive/refs/heads/main.zip" -OutFile $zip
  Expand-Archive -Path $zip -DestinationPath $InstallDir -Force
  $appDir = Get-ChildItem -Directory $InstallDir | Where-Object { $_.Name -like "DecentraEYES*" } | Select-Object -First 1
  python -m pip install -e $appDir.FullName
  Write-Host "Installed! Launch with: python '$($appDir.FullName)\\run_decentraeyes.py' --lan"
}
`;

    if (path === "/api/v1/installer/linux.sh" || path === "/releases/install_decentraeyes_linux.sh") {
      return new Response(linuxSh, {
        headers: {
          "Content-Type": "text/x-shellscript; charset=utf-8",
          "Content-Disposition": 'attachment; filename="install_decentraeyes_linux.sh"',
        },
      });
    }

    if (path === "/api/v1/installer/windows.ps1" || path === "/releases/install_decentraeyes_windows.ps1") {
      return new Response(winPs1, {
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Disposition": 'attachment; filename="install_decentraeyes_windows.ps1"',
        },
      });
    }

    if (path === "/releases/latest-linux.yml" || path === "/releases/latest.yml") {
      const shHash = await sha256Hex(linuxSh);
      const yml = `version: ${LATEST_VERSION}\npath: decentraeyes-desktop-${LATEST_VERSION}.tar.gz\nsha512: ${shHash}\nreleaseDate: 2026-12-16T09:00:00Z\n`;
      return new Response(yml, {
        headers: { "Content-Type": "text/yaml; charset=utf-8", ...corsHeaders },
      });
    }

    if (path === "/updates.json" || path === "/website/updates.json" || path === "/api/v1/updates/check") {
      const cur = url.searchParams.get("current_version") || "0.1.0";
      const plat = (url.searchParams.get("platform") || "linux").toLowerCase();
      const [shHash, psHash] = await Promise.all([sha256Hex(linuxSh), sha256Hex(winPs1)]);
      const artifacts = [
        {
          filename: `decentraeyes-desktop-${LATEST_VERSION}.tar.gz`,
          platform: "linux (Electron App)",
          size_bytes: 120487935,
          size_label: "114.9 MB",
          sha256: "33f63e7114d80c9c00e6228bfcd2f2274abdda6fc595f7977fee4712d62b55a0",
          download_url: `${GITHUB_RELEASE_BASE}/decentraeyes-desktop-${LATEST_VERSION}.tar.gz`,
        },
        {
          filename: `DecentraEYES-${LATEST_VERSION}.AppImage`,
          platform: "linux (AppImage)",
          size_bytes: 126281430,
          size_label: "120.4 MB",
          sha256: "github-release-v0.2.0",
          download_url: `${GITHUB_RELEASE_BASE}/DecentraEYES-${LATEST_VERSION}.AppImage`,
        },
        {
          filename: `DecentraEYES.Setup.${LATEST_VERSION}.exe`,
          platform: "windows (Installer)",
          size_bytes: 121703481,
          size_label: "116.1 MB",
          sha256: "github-release-v0.2.0",
          download_url: `${GITHUB_RELEASE_BASE}/DecentraEYES.Setup.${LATEST_VERSION}.exe`,
        },
        {
          filename: `DecentraEYES.${LATEST_VERSION}.exe`,
          platform: "windows (Portable)",
          size_bytes: 110772290,
          size_label: "105.6 MB",
          sha256: "github-release-v0.2.0",
          download_url: `${GITHUB_RELEASE_BASE}/DecentraEYES.${LATEST_VERSION}.exe`,
        },
        {
          filename: "decentraeyes-0.1.0-py3-none-any.whl",
          platform: "python (Core Wheel)",
          size_bytes: 156487,
          size_label: "152.8 KB (~40 MB w/ deps)",
          sha256: "7db4e974320bf0f784ef76f4703d88ae53ff434f23c15f1e64a6a820865e0460",
          download_url: `${GITHUB_RELEASE_BASE}/decentraeyes-0.1.0-py3-none-any.whl`,
        },
        {
          filename: "install_decentraeyes_linux.sh",
          platform: "linux (Slim CLI + Web UI)",
          size_bytes: linuxSh.length,
          size_label: `${(linuxSh.length / 1024).toFixed(1)} KB (~40 MB install)`,
          sha256: shHash,
          download_url: `${origin}/api/v1/installer/linux.sh`,
        },
        {
          filename: "install_decentraeyes_windows.ps1",
          platform: "windows (PowerShell CLI)",
          size_bytes: winPs1.length,
          size_label: `${(winPs1.length / 1024).toFixed(1)} KB (~40 MB install)`,
          sha256: psHash,
          download_url: `${origin}/api/v1/installer/windows.ps1`,
        },
      ];
      const preferred = artifacts.find((a) => a.platform.toLowerCase().includes(plat)) || artifacts[0];
      const payload = {
        current_version: cur,
        latest_version: LATEST_VERSION,
        update_available: isNewer(LATEST_VERSION, cur),
        platform: plat,
        release_notes:
          "Metabase Light & DataV NOC Dark Themes, First-User Owner Onboarding, VirtualBox/LAN Verified Host Control & GitHub Release Installers.",
        download_url: preferred.download_url,
        sha256: preferred.sha256,
        artifacts,
        github_url: GITHUB_REPO,
        linux_install_script: `${origin}/api/v1/installer/linux.sh`,
        windows_install_script: `${origin}/api/v1/installer/windows.ps1`,
      };
      return new Response(JSON.stringify(payload, null, 2), {
        headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders },
      });
    }

    return new Response("Not Found", { status: 404 });
  },
};
