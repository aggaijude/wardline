// Wardline - Electron shell.
//
// Foreground-only by design: there is no tray icon, no auto-start and no
// service. Closing the window quits the app; quitting stops the Python core,
// which in turn stops the AI model server and the ClamAV daemon. Three
// independent mechanisms make sure nothing survives (see core/procguard.py):
//   1. graceful "app.shutdown" request, 2. stdin pipe closing, 3. parent-PID
//   watch + Windows job object. As a last resort the shell force-kills the
//   core's whole process tree with taskkill /T.

const { app, BrowserWindow, ipcMain, dialog, shell, nativeTheme } = require('electron');
const path = require('path');
const fs = require('fs');
const { spawn, spawnSync } = require('child_process');
const readline = require('readline');

const ROOT = path.join(__dirname, '..');
const IS_PACKED = app.isPackaged;

let win = null;
let core = null;          // ChildProcess
let coreReady = false;
let quitting = false;
let nextId = 1;
const pending = new Map(); // id -> {resolve, reject, timer}

// Methods the renderer may call. Anything else is refused.
const ALLOWED = new Set([
  'status', 'settings.get', 'settings.set', 'scan.start', 'scan.cancel',
  'findings.list', 'findings.action', 'quarantine.list', 'quarantine.restore',
  'quarantine.delete', 'history.list', 'history.clear', 'allowed.remove',
  'analyze.file', 'sandbox.open', 'ai.load', 'ai.unload', 'ai.chat', 'ai.stop',
  'signatures.unload', 'defs.update', 'checkup.run',
]);

// The UI is simple 2D; software rendering saves ~100-150 MB of GPU-process memory.
app.disableHardwareAcceleration();

// Self-test runs use their own profile so they never collide with a window you have open.
if (!IS_PACKED && process.env.WARDLINE_SELFTEST) {
  app.setPath('userData', path.join(require('os').tmpdir(), 'wardline-selftest-profile'));
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
}

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

// ── core process ─────────────────────────────────────────────────────
function coreCommand() {
  if (IS_PACKED) {
    return { cmd: path.join(process.resourcesPath, 'core', 'wardline-core.exe'), args: [], cwd: process.resourcesPath };
  }
  const py = path.join(ROOT, '.venv', 'Scripts', 'python.exe');
  return { cmd: fs.existsSync(py) ? py : 'python', args: ['-u', '-m', 'core.main'], cwd: ROOT };
}

function startCore() {
  const { cmd, args, cwd } = coreCommand();
  const env = { ...process.env, WARDLINE_PARENT_PID: String(process.pid), PYTHONIOENCODING: 'utf-8' };
  if (IS_PACKED) {
    env.WARDLINE_RESOURCE_DIR = process.resourcesPath;
    env.WARDLINE_DATA_DIR = path.join(app.getPath('userData'), 'data');
  }
  coreReady = false;
  core = spawn(cmd, args, { cwd, env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });

  const rl = readline.createInterface({ input: core.stdout });
  rl.on('line', (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.event) {
      if (msg.event === 'ready') coreReady = true;
      send('core:event', msg);
      return;
    }
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    clearTimeout(p.timer);
    if ('error' in msg) p.reject(new Error(msg.error)); else p.resolve(msg.result);
  });
  core.stderr.on('data', (d) => { if (!IS_PACKED) process.stderr.write(d); });
  core.on('error', (err) => send('core:event', { event: 'core.down', data: { error: String(err) } }));
  core.on('exit', (code) => {
    const wasCore = core;
    core = null;
    coreReady = false;
    for (const [, p] of pending) { clearTimeout(p.timer); p.reject(new Error('Core stopped')); }
    pending.clear();
    if (!quitting && wasCore) send('core:event', { event: 'core.down', data: { code } });
  });
}

function callCore(method, params = {}, timeoutMs = 10 * 60 * 1000) {
  return new Promise((resolve, reject) => {
    if (!core || !core.stdin.writable) return reject(new Error('Core is not running'));
    const id = nextId++;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${method} timed out`)); }, timeoutMs);
    pending.set(id, { resolve, reject, timer });
    core.stdin.write(JSON.stringify({ id, method, params }) + '\n');
  });
}

function killCoreTree() {
  if (!core || core.exitCode !== null) return;
  // /T kills the core *and* every process it started, /F forces it.
  spawnSync('taskkill', ['/PID', String(core.pid), '/T', '/F'], { windowsHide: true });
}

async function stopCore() {
  if (!core) return;
  const proc = core;
  const exited = new Promise((r) => proc.once('exit', r));
  try { await Promise.race([callCore('app.shutdown', {}, 2000), exited]); } catch { /* ignore */ }
  try { proc.stdin.end(); } catch { /* ignore */ }
  const timeout = new Promise((r) => setTimeout(r, 5000));
  await Promise.race([exited, timeout]);
  if (proc.exitCode === null) {
    spawnSync('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { windowsHide: true });
  }
}

// ── window ───────────────────────────────────────────────────────────
function themeColors() {
  const dark = nativeTheme.shouldUseDarkColors;
  return dark ? { bg: '#1f1e1c', fg: '#e8e5dd' } : { bg: '#f6f4ee', fg: '#3a3833' };
}

function createWindow() {
  const c = themeColors();
  win = new BrowserWindow({
    width: 1220, height: 800, minWidth: 980, minHeight: 640,
    show: false,
    title: 'Wardline',
    icon: path.join(ROOT, 'logo.ico'),
    backgroundColor: c.bg,
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: c.bg, symbolColor: c.fg, height: 40 },
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  if (!IS_PACKED && process.env.WARDLINE_SELFTEST) selfTest(process.env.WARDLINE_SELFTEST);
  // Links open in the real browser, never inside the app.
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  // Closing the window means quitting. There is no "minimise to tray".
  win.on('closed', () => { win = null; app.quit(); });
}

// Development only: visit each page and save a screenshot, then quit.
// WARDLINE_SELFTEST=<folder>  [WARDLINE_SELFTEST_STEPS=js;js;...]
async function selfTest(dir) {
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  fs.mkdirSync(dir, { recursive: true });
  await wait(3500);
  const steps = (process.env.WARDLINE_SELFTEST_STEPS || "home;scan;detections;quarantine;analyze;assistant;settings")
    .split(';').filter(Boolean);
  let n = 0;
  for (const step of steps) {
    const [page, ...rest] = step.split('|');
    const js = rest.join('|');
    try {
      await win.webContents.executeJavaScript(js || `App.go(${JSON.stringify(page)})`);
    } catch (err) { console.error(`selftest step ${page} failed:`, err.message); }
    await wait(js ? 6000 : 1500);
    const img = await win.webContents.capturePage();
    fs.writeFileSync(path.join(dir, `${String(++n).padStart(2, '0')}-${page}.png`), img.toPNG());
  }
  if (!process.env.WARDLINE_SELFTEST_KEEP) app.quit();
}

// ── IPC ──────────────────────────────────────────────────────────────
ipcMain.handle('core:call', async (_e, method, params) => {
  if (!ALLOWED.has(method)) throw new Error(`Not allowed: ${method}`);
  return callCore(method, params);
});
ipcMain.handle('core:ready', () => coreReady);
ipcMain.handle('core:restart', async () => {
  if (core) await stopCore();
  startCore();
  return true;
});
ipcMain.handle('dialog:files', async () => {
  const r = await dialog.showOpenDialog(win, { properties: ['openFile', 'multiSelections'] });
  return r.canceled ? [] : r.filePaths;
});
ipcMain.handle('dialog:folder', async () => {
  const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] });
  return r.canceled ? [] : r.filePaths;
});
ipcMain.handle('shell:show', (_e, p) => { if (typeof p === 'string' && fs.existsSync(p)) shell.showItemInFolder(p); });
ipcMain.handle('shell:openLogs', () => {
  const dir = IS_PACKED ? path.join(app.getPath('userData'), 'data', 'logs') : path.join(ROOT, 'data', 'logs');
  shell.openPath(dir);
});
ipcMain.handle('app:metrics', () => {
  const procs = app.getAppMetrics().map((m) => ({
    pid: m.pid, type: m.type, rss: (m.memory.workingSetSize || 0) * 1024,
  }));
  return { processes: procs, total: procs.reduce((a, p) => a + p.rss, 0) };
});
ipcMain.handle('app:theme', (_e, mode) => {
  nativeTheme.themeSource = ['light', 'dark', 'system'].includes(mode) ? mode : 'system';
  const c = themeColors();
  if (win) {
    win.setBackgroundColor(c.bg);
    try { win.setTitleBarOverlay({ color: c.bg, symbolColor: c.fg, height: 40 }); } catch { /* ignore */ }
  }
  return nativeTheme.shouldUseDarkColors;
});
ipcMain.handle('app:quit', () => app.quit());

// ── lifecycle ────────────────────────────────────────────────────────
app.whenReady().then(() => {
  startCore();
  createWindow();
});

app.on('window-all-closed', () => app.quit());

app.on('before-quit', (e) => {
  if (quitting) return;
  quitting = true;
  if (!core) return;
  e.preventDefault();
  stopCore().finally(() => app.exit(0));
});

// Belt and braces for abnormal exits of the shell itself.
process.on('exit', killCoreTree);
process.on('uncaughtException', (err) => { console.error(err); killCoreTree(); app.exit(1); });
