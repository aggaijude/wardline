const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('wardline', {
  call: (method, params) => ipcRenderer.invoke('core:call', method, params || {}),
  coreReady: () => ipcRenderer.invoke('core:ready'),
  restartCore: () => ipcRenderer.invoke('core:restart'),
  onEvent: (cb) => {
    const fn = (_e, msg) => cb(msg);
    ipcRenderer.on('core:event', fn);
    return () => ipcRenderer.removeListener('core:event', fn);
  },
  pickFiles: () => ipcRenderer.invoke('dialog:files'),
  pickFolder: () => ipcRenderer.invoke('dialog:folder'),
  showInFolder: (p) => ipcRenderer.invoke('shell:show', p),
  openLogs: () => ipcRenderer.invoke('shell:openLogs'),
  metrics: () => ipcRenderer.invoke('app:metrics'),
  setTheme: (mode) => ipcRenderer.invoke('app:theme', mode),
  quit: () => ipcRenderer.invoke('app:quit'),
  pathForFile: (file) => webUtils.getPathForFile(file),
});
