const { app, BrowserWindow, ipcMain, shell, dialog } = require("electron");
const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const { spawn } = require("child_process");

let autoUpdater = null;
try {
  ({ autoUpdater } = require("electron-updater"));
} catch (_) {
  autoUpdater = null;
}

let mainWindow = null;
let localBackendProc = null;

function ensureLinuxDesktopIcon() {
  if (process.platform !== "linux") return;
  try {
    const iconSrc = path.join(__dirname, "assets", "icon.png");
    if (!fs.existsSync(iconSrc)) return;
    const iconDir = path.join(os.homedir(), ".local", "share", "icons", "hicolor", "512x512", "apps");
    const appDir = path.join(os.homedir(), ".local", "share", "applications");
    fs.mkdirSync(iconDir, { recursive: true });
    fs.mkdirSync(appDir, { recursive: true });
    const iconDst = path.join(iconDir, "decentraeyes.png");
    fs.copyFileSync(iconSrc, iconDst);
    const desktopFile = path.join(appDir, "decentraeyes.desktop");
    fs.writeFileSync(
      desktopFile,
      [
        "[Desktop Entry]",
        "Type=Application",
        "Name=DecentraEYES",
        "Comment=DecentraEYES Enterprise Control Centre",
        `Icon=${iconDst}`,
        "Terminal=false",
        "Categories=Utility;Security;",
        "StartupWMClass=DecentraEYES",
        "",
      ].join("\n"),
    );
  } catch (_) {}
}

function createWindow() {
  app.setName("DecentraEYES");
  ensureLinuxDesktopIcon();
  const iconPath = path.join(__dirname, "assets", "icon.png");
  mainWindow = new BrowserWindow({
    width: 1420,
    height: 900,
    minWidth: 1024,
    minHeight: 700,
    title: "DecentraEYES Enterprise Control Centre",
    ...(fs.existsSync(iconPath) ? { icon: iconPath } : {}),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, "renderer", "index.html"));

  if (process.env.DECENTRAEYES_ELECTRON_SMOKE === "1") {
    mainWindow.webContents.once("did-finish-load", () => {
      console.log("ELECTRON_SMOKE_OK");
      setTimeout(() => app.quit(), 250);
    });
  }
}

function broadcastUpdateStatus(payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send("updates:status", payload);
  }
}

const DEFAULT_PUBLIC_UPDATE_ORIGIN = "https://decentraeyes-portal.decentraeyes-hub.workers.dev";

async function checkUpdatesWithFallback(hubUrl) {
  const version = app.getVersion();
  const baseHub = (hubUrl || process.env.DECENTRAEYES_BACKEND_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");

  // 1. Try Electron native autoUpdater if packaged and configured
  if (autoUpdater && app.isPackaged) {
    try {
      const feedUrl = process.env.DECENTRAEYES_UPDATE_URL || `${DEFAULT_PUBLIC_UPDATE_ORIGIN}/releases`;
      autoUpdater.setFeedURL({ provider: "generic", url: feedUrl });
      autoUpdater.autoDownload = true;
      const result = await autoUpdater.checkForUpdates();
      if (result && result.updateInfo) {
        const latest = result.updateInfo.version;
        return {
          source: "electron-updater",
          current_version: version,
          latest_version: latest,
          update_available: latest !== version,
          release_notes: "Automatic native update ready via electron-updater.",
          download_url: `${feedUrl}/`,
        };
      }
    } catch (err) {
      broadcastUpdateStatus({ state: "info", message: `Native feed note: ${err.message}` });
    }
  }

  // 2. Query public Cloudflare Portal first, then fall back to local Hub /api/v1/updates/check
  const plat = process.platform === "win32" ? "windows" : (process.platform === "darwin" ? "macos" : "linux");
  const candidates = [
    process.env.DECENTRAEYES_UPDATE_URL,
    `${DEFAULT_PUBLIC_UPDATE_ORIGIN}/api/v1/updates/check?current_version=${encodeURIComponent(version)}&platform=${plat}`,
    `${baseHub}/api/v1/updates/check?current_version=${encodeURIComponent(version)}&platform=${plat}`,
  ].filter(Boolean);

  let lastErr = null;
  for (const feedUrl of candidates) {
    try {
      const resp = await fetch(feedUrl);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      broadcastUpdateStatus({
        state: data.update_available ? "available" : "up-to-date",
        ...data,
      });
      return { source: feedUrl.startsWith(DEFAULT_PUBLIC_UPDATE_ORIGIN) ? "cloudflare-edge" : "hub-feed", ...data };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("Update check failed");
}

app.whenReady().then(() => {
  if (autoUpdater) {
    autoUpdater.on("update-available", (info) =>
      broadcastUpdateStatus({ state: "available", latest_version: info.version, message: `Update v${info.version} found, downloading...` })
    );
    autoUpdater.on("update-downloaded", (info) =>
      broadcastUpdateStatus({ state: "downloaded", latest_version: info.version, message: `Update v${info.version} downloaded and ready to install on restart.` })
    );
    autoUpdater.on("error", (err) =>
      broadcastUpdateStatus({ state: "error", message: String(err) })
    );
  }

  ipcMain.handle("app:info", () => ({
    version: app.getVersion(),
    platform: process.platform,
    arch: process.arch,
    packaged: app.isPackaged,
    defaultHubUrl: process.env.DECENTRAEYES_BACKEND_URL || "http://127.0.0.1:8000",
    portalUrl: DEFAULT_PUBLIC_UPDATE_ORIGIN,
    githubUrl: "https://github.com/Tamk-Phils/DecentraEYES",
  }));

  ipcMain.handle("updates:check", async (_event, hubUrl) => {
    return checkUpdatesWithFallback(hubUrl);
  });

  ipcMain.handle("updates:downloadAndInstall", async (_event, downloadUrl) => {
    if (autoUpdater && app.isPackaged) {
      try {
        await autoUpdater.downloadUpdate();
        autoUpdater.quitAndInstall();
        return { ok: true, mode: "native_quit_and_install" };
      } catch (_) {}
    }
    if (downloadUrl) {
      await shell.openExternal(downloadUrl);
      return { ok: true, mode: "opened_installer_url" };
    }
    return { ok: false, error: "No installer URL available" };
  });

  ipcMain.handle("backend:startLocal", async () => {
    const healthUrl = "http://127.0.0.1:8000/api/v1/health";
    const isUp = async () => {
      try {
        const r = await fetch(healthUrl, { signal: AbortSignal.timeout(1200) });
        return r.ok;
      } catch (_) {
        return false;
      }
    };
    if (await isUp()) {
      return { ok: true, message: "DecentraEYES Hub is online on port 8000 (LAN sharing ready)." };
    }
    try {
      const dataDir = path.join(os.homedir(), ".decentraeyes", "hub_data");
      fs.mkdirSync(dataDir, { recursive: true });
      const jwtPath = path.join(dataDir, "jwt.secret");
      let jwtSecret = process.env.DECENTRAEYES_JWT_SECRET || "";
      if (!jwtSecret) {
        if (fs.existsSync(jwtPath)) {
          jwtSecret = fs.readFileSync(jwtPath, "utf8").trim();
        } else {
          jwtSecret = crypto.randomBytes(32).toString("hex");
          fs.writeFileSync(jwtPath, jwtSecret, { mode: 0o600 });
        }
      }

      const repoRoot = path.resolve(__dirname, "..");
      const hasRepo = !app.isPackaged && fs.existsSync(path.join(repoRoot, "decentraeyes", "backend", "app.py"));
      const pyCandidates = [
        path.join(os.homedir(), ".decentraeyes", "venv", "bin", "python"),
        path.join(os.homedir(), ".decentraeyes", "venv", "Scripts", "python.exe"),
        "python3",
        "python",
      ];
      let spawned = false;
      let lastErr = "Python runtime not found";
      const env = {
        ...process.env,
        DECENTRAEYES_HOST: process.env.DECENTRAEYES_HOST || "0.0.0.0",
        DECENTRAEYES_PORT: "8000",
        DECENTRAEYES_DATABASE_URL: `sqlite:///${path.join(dataDir, "decentraeyes_hub.db").replace(/\\/g, "/")}`,
        DECENTRAEYES_JWT_SECRET: jwtSecret,
        DECENTRAEYES_AGENT_QUEUE_DB: path.join(dataDir, "agent_queue.db"),
        DECENTRAEYES_DESKTOP_CACHE_DB: path.join(dataDir, "desktop_cache.db"),
      };

      for (const py of pyCandidates) {
        if (py.includes(path.sep) && !fs.existsSync(py)) continue;
        try {
          localBackendProc = spawn(py, ["-m", "decentraeyes.backend.app"], {
            cwd: hasRepo ? repoRoot : dataDir,
            env,
            detached: false,
            stdio: "ignore",
          });
          localBackendProc.on("error", (err) => { lastErr = err.message; });
          spawned = true;
          break;
        } catch (err) {
          lastErr = String(err);
        }
      }
      if (!spawned) return { ok: false, message: `Could not start Local Hub: ${lastErr}` };

      for (let i = 0; i < 30; i++) {
        if (await isUp()) {
          return { ok: true, message: "Started DecentraEYES Hub (LAN + VirtualBox reachable on port 8000)." };
        }
        await new Promise((r) => setTimeout(r, 300));
      }
      return { ok: false, message: "Hub process started but did not respond on port 8000 within 9s. Ensure decentraeyes package is installed." };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  });

  ipcMain.handle("files:saveBytes", async (_event, payload) => {
    const suggestedName = path.basename(String(payload?.suggestedName || "decentraeyes_export.bin"));
    const buf = Buffer.from(String(payload?.base64Data || ""), "base64");
    const autoDir = process.env.DECENTRAEYES_AUTO_DOWNLOAD_DIR;
    if (autoDir) {
      fs.mkdirSync(autoDir, { recursive: true });
      const target = path.join(autoDir, suggestedName);
      fs.writeFileSync(target, buf);
      return { ok: true, canceled: false, filePath: target, bytes: buf.length };
    }
    const downloadsDir = app.getPath("downloads");
    const defaultPath = path.join(downloadsDir, suggestedName);
    const res = await dialog.showSaveDialog(mainWindow, {
      title: "Save DecentraEYES File",
      defaultPath,
    });
    if (res.canceled || !res.filePath) {
      return { ok: false, canceled: true };
    }
    fs.writeFileSync(res.filePath, buf);
    return { ok: true, canceled: false, filePath: res.filePath, bytes: buf.length };
  });

  ipcMain.handle("app:openExternal", async (_event, url) => {
    if (typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"))) {
      await shell.openExternal(url);
      return true;
    }
    return false;
  });

  createWindow();

  // Automatic background update check shortly after startup
  if (process.env.DECENTRAEYES_ELECTRON_SMOKE !== "1") {
    setTimeout(() => {
      checkUpdatesWithFallback().catch(() => {});
    }, 3500);
  }

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  if (localBackendProc && !localBackendProc.killed) {
    try { localBackendProc.kill(); } catch (_) {}
  }
  if (process.platform !== "darwin") app.quit();
});
