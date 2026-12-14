'use strict';

Pages.scan = {
  async start(kind, paths) {
    const r = await attempt(() => call('scan.start', { kind, paths }), 'Could not start scan');
    if (!r) return;
    App.scan = r;
    App.scanFindings = [];
    App.go('scan');
  },

  render(el) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>Scan</h1><p class="sub">Scans run only while Wardline is open and stop the moment you close it.</p></div></div>
      <div id="s-live"></div>
      <div class="grid3" id="s-options">
        <div class="card click option" data-kind="quick"><div class="ic">${icon('bolt')}</div><h3>Quick scan</h3>
          <div class="muted">Running programs, startup entries, Downloads, Desktop, Documents, AppData and temp folders.</div></div>
        <div class="card click option" data-kind="full"><div class="ic">${icon('drive')}</div><h3>Full scan</h3>
          <div class="muted">Programs, scripts, Office files, PDFs and archives on every drive.</div></div>
        <div class="card option"><div class="ic">${icon('folder')}</div><h3>Custom scan</h3>
          <div class="muted">Every file inside a folder, or files you pick.</div>
          <div class="row" style="margin-top:auto"><button class="btn sm" id="s-folder">${icon('folder')}Folder…</button><button class="btn sm" id="s-files">${icon('file')}Files…</button></div></div>
      </div>
      <div class="drop section" id="s-drop">${icon('file')}<div><b>Drop files or folders here</b> to scan them</div></div>
      <div class="section" id="s-results"></div>`;

    el.addEventListener('click', async (e) => {
      const opt = e.target.closest('[data-kind]');
      if (opt && !this.busy()) return this.start(opt.dataset.kind);
      if (e.target.closest('#s-cancel')) { await attempt(() => call('scan.cancel')); return; }
      if (e.target.closest('#s-folder')) { const p = await window.wardline.pickFolder(); if (p.length) this.start('custom', p); return; }
      if (e.target.closest('#s-files')) { const p = await window.wardline.pickFiles(); if (p.length) this.start('custom', p); return; }
      if (e.target.closest('#s-drop')) { const p = await window.wardline.pickFiles(); if (p.length) this.start('custom', p); }
    });
    const drop = $('#s-drop', el);
    drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', (e) => {
      e.preventDefault(); drop.classList.remove('over');
      const paths = Array.from(e.dataTransfer.files).map((f) => window.wardline.pathForFile(f)).filter(Boolean);
      if (paths.length && !this.busy()) this.start('custom', paths);
    });
    bindFindingCards($('#s-results', el), () => App.scanFindings, () => this.renderResults());
    this.off = App.on((m) => {
      if (m.event === 'scan.progress' || m.event === 'scan.done') this.renderLive();
      if (m.event === 'scan.finding' || m.event === 'scan.done') this.renderResults();
    });
    this.renderLive();
    this.renderResults();
  },

  leave() { this.off && this.off(); },

  busy() { return App.scan && ['starting', 'loading-signatures', 'scanning'].includes(App.scan.phase); },

  renderLive() {
    if (!this.el?.isConnected) return;
    const s = App.scan;
    const live = $('#s-live', this.el);
    $$('#s-options .option', this.el).forEach((o) => { o.style.opacity = this.busy() ? '.5' : ''; o.style.pointerEvents = this.busy() ? 'none' : ''; });
    if (!s) { live.innerHTML = ''; return; }
    const name = { quick: 'Quick scan', full: 'Full scan', custom: 'Custom scan' }[s.kind];
    const running = this.busy();
    const pct = s.walk_done && s.discovered ? Math.min(100, (s.scanned / s.discovered) * 100) : 0;
    let phase;
    if (s.phase === 'loading-signatures') phase = 'Loading malware signatures… (about 10-30 seconds, then released after the scan)';
    else if (s.phase === 'scanning') phase = s.walk_done ? `${Math.round(pct)}% · ${s.scanned.toLocaleString()} of ${s.discovered.toLocaleString()} files` : `${s.scanned.toLocaleString()} files checked · still finding files (${s.discovered.toLocaleString()} so far)`;
    else if (s.phase === 'done') phase = `Finished: ${s.scanned.toLocaleString()} files in ${fmtDuration(s.elapsed)}`;
    else if (s.phase === 'cancelled') phase = `Cancelled after ${s.scanned.toLocaleString()} files`;
    else if (s.phase === 'failed') phase = 'The scan stopped because of an error. See logs.';
    else phase = 'Starting…';
    const found = s.threats + s.suspicious;
    live.innerHTML = `<div class="card" style="margin-bottom:18px">
      <div class="row"><h2 style="margin:0">${esc(name)}</h2>
        ${running ? '<span class="badge info">Running</span>' : found ? `<span class="badge ${s.threats ? 'threat' : 'suspicious'}">${found} found</span>` : s.phase === 'done' ? '<span class="badge ok">Nothing found</span>' : ''}
        <span class="spacer"></span>
        ${running ? `<button class="btn" id="s-cancel">${icon('stop')}Cancel</button>` : ''}</div>
      <div class="progress ${running && (!s.walk_done || s.phase !== 'scanning') ? 'indet' : ''}" style="margin:14px 0 8px"><i style="width:${running ? pct : 100}%"></i></div>
      <div class="row small"><span>${esc(phase)}</span><span class="spacer"></span><span class="muted">${fmtDuration(s.elapsed)}${s.skipped ? ` · ${s.skipped} unreadable` : ''}${s.phase !== 'loading-signatures' && !s.signatures ? ' · <span style="color:var(--warn)">without ClamAV signatures</span>' : ''}</span></div>
      ${running && s.current ? `<div class="mono faint small" style="margin-top:6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(shortPath(s.current, 120))}</div>` : ''}
    </div>`;
  },

  renderResults() {
    if (!this.el?.isConnected) return;
    const r = $('#s-results', this.el);
    const list = App.scanFindings;
    r.innerHTML = list.length ? `<h2>Found in this scan</h2>${list.map(findingCard).join('')}` : '';
  },

  onStatus() { this.renderLive(); },
};
