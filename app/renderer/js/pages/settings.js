'use strict';

Pages.settings = {
  defsLog: [],
  defsBusy: false,

  async render(el) {
    this.el = el;
    App.settings = await attempt(() => call('settings.get')) || App.settings;
    const s = App.settings;
    const st = App.status;
    if (!s || !st) { el.innerHTML = '<div class="muted">Loading…</div>'; return; }
    const ai = st.ai;
    el.innerHTML = `
      <div class="page-head"><div><h1>Settings</h1><p class="sub">Wardline ${esc(st.version)}</p></div></div>
      <div class="stack">
        <div class="card"><h2>Running &amp; resources</h2>
          <div class="notice" style="margin-bottom:10px">${icon('power')}<div>
            Wardline has <b>no background mode</b>: no tray icon, no service, and it does not start with Windows.
            When you close the window, every part of it stops (the scanner, live watch, the signature engine and the AI model) and its memory is released.
            Windows enforces this: all helper processes run inside a job that Windows ends together with the app.</div></div>
          <div id="st-procs"></div>
        </div>

        <div class="card"><h2>Appearance</h2>
          <div class="setting"><div class="txt"><b>Theme</b></div>
            <div class="seg" id="st-theme">${['system', 'light', 'dark'].map((t) => `<button data-v="${t}" class="${s.theme === t ? 'on' : ''}">${t[0].toUpperCase() + t.slice(1)}</button>`).join('')}</div></div>
        </div>

        <div class="card"><h2>Protection</h2>
          ${toggle('watch_while_open', 'Live watch while the app is open', 'Checks new files in Downloads and Desktop as soon as they appear. Stops when you close Wardline.', s.watch_while_open)}
          ${toggle('auto_quarantine', 'Quarantine confirmed threats automatically', 'Only for known malware (signature or critical rule matches). Suspicious files always wait for you.', s.auto_quarantine)}
          <div class="setting"><div class="txt"><b>Excluded folders and files</b><div class="muted">Never scanned. Wardline's own folders are always excluded.</div>
            <div id="st-excl" class="chips" style="margin-top:8px"></div></div>
            <button class="btn sm" id="st-excl-add">${icon('folder')}Add folder</button></div>
          <div class="setting"><div class="txt"><b>Allowed files</b><div class="muted">Files you marked as safe. They are matched by content, so a changed file is checked again.</div>
            <div id="st-allowed" style="margin-top:8px"></div></div></div>
        </div>

        <div class="card"><h2>Malware signatures</h2>
          <div class="setting"><div class="txt"><b>ClamAV database</b>
            <div class="muted">${st.engines.clamav.db_age_days != null ? `Last updated ${Math.round(st.engines.clamav.db_age_days)} days ago.` : 'No database found.'}
            Loaded only while scanning (about 1 GB of memory), then released.</div></div>
            <button class="btn sm" id="st-defs">${icon('refresh')}Update now</button></div>
          <div class="log" id="st-defs-log" style="display:none"></div>
          ${numberSetting('clamav_idle_unload_min', 'Release signatures after', 'minutes without scanning', s.clamav_idle_unload_min, 1, 30)}
        </div>

        <div class="card"><h2>AI assistant</h2>
          <div class="setting"><div class="txt"><b>Model</b><div class="muted">Any .gguf file inside the <span class="mono">models</span> folder appears here.</div></div>
            <select id="st-model"><option value="">Automatic${ai.models.length ? '' : ' (none found)'}</option>
              ${ai.models.map((m) => `<option value="${esc(m.file)}" ${s.ai_model === m.file ? 'selected' : ''}>${esc(m.file)} (${fmtBytes(m.size)})</option>`).join('')}</select></div>
          <div class="setting"><div class="txt"><b>Effort</b><div class="muted">How much of your CPU the model uses and how detailed its answers are.</div></div>
            <div class="seg" id="st-effort">${['low', 'medium', 'high', 'max'].map((k) => `<button data-v="${k}" class="${s.ai_effort === k ? 'on' : ''}">${ai.effort[k].label}</button>`).join('')}</div></div>
          <table class="tbl" style="margin:4px 0 8px"><thead><tr><th>Level</th><th>CPU threads</th><th>Context</th><th>Max reply</th><th></th></tr></thead><tbody>
            ${['low', 'medium', 'high', 'max'].map((k) => { const e = ai.effort[k]; return `<tr><td><b>${e.label}</b></td><td>${e.threads} of ${ai.cpu.logical}</td><td>${e.ctx.toLocaleString()} tokens</td><td>${e.max_tokens} tokens</td><td class="muted small">${esc(e.blurb)}</td></tr>`; }).join('')}
          </tbody></table>
          ${numberSetting('ai_idle_unload_min', 'Unload the model after', 'idle minutes (0 = keep loaded until you close Wardline)', s.ai_idle_unload_min, 0, 120)}
        </div>

        <div class="card"><h2>Troubleshooting</h2>
          <div class="setting"><div class="txt"><b>Log files</b><div class="muted">Engine, ClamAV and AI logs. Conversations are never logged.</div></div>
            <button class="btn sm" id="st-logs">${icon('external')}Open logs folder</button></div>
          <div class="setting"><div class="txt"><b>Scan history</b><div class="muted">Clears the list of past scans and resolved detections.</div></div>
            <button class="btn sm danger" id="st-clear">Clear history</button></div>
        </div>
      </div>`;
    this.bind();
    this.renderExclusions();
    this.renderAllowed();
    this.onStatus();
    if (this.defsLog.length) this.showDefsLog();
  },

  bind() {
    const el = this.el;
    const set = async (patch) => {
      const r = await attempt(() => call('settings.set', patch), 'Could not save');
      if (r) { App.settings = r; App.poll(); }
      return r;
    };
    $('#st-theme', el).addEventListener('click', async (e) => {
      const v = e.target.closest('[data-v]')?.dataset.v; if (!v) return;
      if (await set({ theme: v })) { await App.applyTheme(v); $$('#st-theme button', el).forEach((b) => b.classList.toggle('on', b.dataset.v === v)); }
    });
    $('#st-effort', el).addEventListener('click', async (e) => {
      const v = e.target.closest('[data-v]')?.dataset.v; if (!v) return;
      if (await set({ ai_effort: v })) $$('#st-effort button', el).forEach((b) => b.classList.toggle('on', b.dataset.v === v));
    });
    $('#st-model', el).addEventListener('change', (e) => set({ ai_model: e.target.value }));
    $$('input[data-toggle]', el).forEach((i) => i.addEventListener('change', () => set({ [i.dataset.toggle]: i.checked })));
    $$('input[data-num]', el).forEach((i) => i.addEventListener('change', () => {
      const v = Math.max(+i.min, Math.min(+i.max, parseInt(i.value, 10) || 0)); i.value = v; set({ [i.dataset.num]: v });
    }));
    $('#st-excl-add', el).addEventListener('click', async () => {
      const p = await window.wardline.pickFolder();
      if (p.length && await set({ exclusions: [...new Set([...App.settings.exclusions, p[0]])] })) this.renderExclusions();
    });
    $('#st-excl', el).addEventListener('click', async (e) => {
      const x = e.target.closest('[data-rm]'); if (!x) return;
      if (await set({ exclusions: App.settings.exclusions.filter((p) => p !== x.dataset.rm) })) this.renderExclusions();
    });
    $('#st-defs', el).addEventListener('click', (e) => this.updateDefs(e.currentTarget));
    $('#st-logs', el).addEventListener('click', () => window.wardline.openLogs());
    $('#st-clear', el).addEventListener('click', async () => {
      if (await confirmDialog({ title: 'Clear scan history?', text: 'Past scans and resolved detections are removed. Open detections and quarantine are kept.', ok: 'Clear', danger: true })) {
        await attempt(() => call('history.clear')); toast('History cleared');
      }
    });
    $('#st-allowed', el).addEventListener('click', async (e) => {
      const x = e.target.closest('[data-unallow]'); if (!x) return;
      await attempt(() => call('allowed.remove', { sha256: x.dataset.unallow })); this.renderAllowed();
    });
  },

  renderExclusions() {
    const list = App.settings.exclusions;
    $('#st-excl', this.el).innerHTML = list.length ? list.map((p) => `<span class="attach mono">${esc(shortPath(p, 60))}<button data-rm="${esc(p)}" aria-label="Remove">${icon('x').replace('<svg', '<svg width="11" height="11"')}</button></span>`).join('') : '<span class="faint small">None</span>';
  },

  async renderAllowed() {
    const h = await attempt(() => call('history.list'));
    if (!h || !this.el?.isConnected) return;
    $('#st-allowed', this.el).innerHTML = h.allowed.length ? h.allowed.map((a) => `<div class="row small" style="padding:3px 0"><span class="mono break">${esc(shortPath(a.path, 80))}</span><span class="spacer"></span><button class="btn sm ghost" data-unallow="${esc(a.sha256)}">Remove</button></div>`).join('') : '<span class="faint small">None</span>';
  },

  onStatus() {
    if (!this.el?.isConnected || !App.status) return;
    const procs = [...(App.status.resources.processes || []).map((p) => ({ name: p.name, rss: p.rss, pid: p.pid })),
      ...((App.metrics?.processes) || []).map((p) => ({ name: `Wardline window (${p.type})`, rss: p.rss, pid: p.pid }))];
    const total = procs.reduce((a, p) => a + p.rss, 0);
    const label = (n) => ({ 'python.exe': 'Scanning engine', 'wardline-core.exe': 'Scanning engine', 'clamd.exe': 'ClamAV signatures', 'llama-server.exe': 'AI model', 'conhost.exe': 'Console host (helper)' }[n] || n);
    const box = $('#st-procs', this.el);
    if (box) box.innerHTML = `<table class="tbl"><thead><tr><th>Process</th><th>PID</th><th style="text-align:right">Memory</th></tr></thead><tbody>
      ${procs.map((p) => `<tr><td>${esc(label(p.name))}</td><td class="mono small faint">${p.pid}</td><td style="text-align:right">${fmtBytes(p.rss)}</td></tr>`).join('')}
      <tr><td><b>Total</b></td><td></td><td style="text-align:right"><b>${fmtBytes(total)}</b></td></tr></tbody></table>
      <div class="row" style="margin-top:10px">
        ${App.status.ai.state === 'ready' ? '<button class="btn sm" id="st-unload-ai">Unload AI model</button>' : ''}
        ${App.status.engines.clamav.state === 'ready' && !Pages.scan.busy() ? '<button class="btn sm" id="st-unload-sig">Release signatures</button>' : ''}
        <span class="spacer"></span><button class="btn sm danger" id="st-quit">${icon('power')}Quit Wardline</button></div>`;
    $('#st-unload-ai', this.el)?.addEventListener('click', () => attempt(() => call('ai.unload')).then(() => App.poll()));
    $('#st-unload-sig', this.el)?.addEventListener('click', () => attempt(() => call('signatures.unload')).then(() => App.poll()));
    $('#st-quit', this.el)?.addEventListener('click', () => window.wardline.quit());
  },

  async updateDefs(btn) {
    if (this.defsBusy) return;
    this.defsBusy = true;
    this.defsLog = [];
    if (btn) btn.disabled = true;
    toast('Updating malware signatures', 'Downloading from the ClamAV servers. This can take a few minutes.');
    const r = await attempt(() => call('defs.update'), 'Update failed');
    if (!r) { this.defsBusy = false; if (btn) btn.disabled = false; }
    this.showDefsLog();
  },

  showDefsLog() {
    const box = this.el?.isConnected && $('#st-defs-log', this.el);
    if (!box) return;
    box.style.display = '';
    box.textContent = this.defsLog.slice(-40).join('\n') || 'Starting…';
    box.scrollTop = box.scrollHeight;
  },

  onEvent({ event, data }) {
    if (event === 'defs.progress') { this.defsLog.push(data.line); this.showDefsLog(); }
    if (event === 'defs.done') {
      this.defsBusy = false;
      this.defsLog.push(data.ok ? `Done: ${data.message}` : `Failed: ${data.message}`);
      this.showDefsLog();
      toast(data.ok ? 'Signatures up to date' : 'Signature update failed', data.message, data.ok ? 'ok' : 'threat');
      App.poll();
      if (App.page === 'settings') App.go('settings');
    }
  },
};

function toggle(key, title, text, on) {
  return `<div class="setting"><div class="txt"><b>${esc(title)}</b><div class="muted">${esc(text)}</div></div>
    <label class="switch"><input type="checkbox" data-toggle="${key}" ${on ? 'checked' : ''} aria-label="${esc(title)}"><span></span></label></div>`;
}

function numberSetting(key, title, unit, val, min, max) {
  return `<div class="setting"><div class="txt"><b>${esc(title)}</b></div>
    <input class="input" type="number" style="width:76px" data-num="${key}" value="${val}" min="${min}" max="${max}"><span class="muted small" style="max-width:260px">${esc(unit)}</span></div>`;
}
