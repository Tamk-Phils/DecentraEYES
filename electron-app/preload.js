const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("decentraEyesNative", {
  getAppInfo: () => ipcRenderer.invoke("app:info"),
  checkForUpdates: (hubUrl) => ipcRenderer.invoke("updates:check", hubUrl),
  downloadAndInstallUpdate: (downloadUrl) => ipcRenderer.invoke("updates:downloadAndInstall", downloadUrl),
  startLocalBackend: () => ipcRenderer.invoke("backend:startLocal"),
  saveFile: (suggestedName, base64Data) => ipcRenderer.invoke("files:saveBytes", { suggestedName, base64Data }),
  openExternal: (url) => ipcRenderer.invoke("app:openExternal", url),
  onUpdateStatus: (handler) => {
    const wrapped = (_event, payload) => handler(payload);
    ipcRenderer.on("updates:status", wrapped);
    return () => ipcRenderer.removeListener("updates:status", wrapped);
  },
});
