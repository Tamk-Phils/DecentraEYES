const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("decentraEyesNative", {
  getAppInfo: () => ipcRenderer.invoke("app:info"),
  checkForUpdates: (hubUrl) => ipcRenderer.invoke("updates:check", hubUrl),
  downloadAndInstallUpdate: (downloadUrl) => ipcRenderer.invoke("updates:downloadAndInstall", downloadUrl),
  startLocalBackend: () => ipcRenderer.invoke("backend:startLocal"),
  openExternal: (url) => ipcRenderer.invoke("app:openExternal", url),
  onUpdateStatus: (handler) => {
    const wrapped = (_event, payload) => handler(payload);
    ipcRenderer.on("updates:status", wrapped);
    return () => ipcRenderer.removeListener("updates:status", wrapped);
  },
});
