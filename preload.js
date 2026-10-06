const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("msa", {
  folder: () => ipcRenderer.invoke("folder"),
  check: () => ipcRenderer.invoke("check"),
  analyze: data => ipcRenderer.invoke("analyze", data),
  export: data => ipcRenderer.invoke("export", data),
  getConfig: () => ipcRenderer.invoke("config-get"),
  setConfig: data => ipcRenderer.invoke("config-set", data),
  installTool: tool => ipcRenderer.invoke("install-tool", tool),
  installAll: () => ipcRenderer.invoke("install-all"),
  onInstallProgress: cb => {
    ipcRenderer.on("install-progress", (_, data) => cb(data));
    return () => ipcRenderer.removeAllListeners("install-progress");
  }
});
