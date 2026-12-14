'use strict';

Pages.home = {
  render(el) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>${greeting()}</h1><p class="sub">Wardline only runs while this window is open. Close it and everything stops.</p></div></div>
      <div id="h-hero"></div>
      <div class="grid3 section" style="margin-top:14px">
        <div class="card click option" data-scan="quick">
          <div class="ic">${icon('bolt')}</div><h3>Quick scan</h3>
          <div class="muted">Running programs, startup items, Downloads, Desktop, Documents and temp folders.</div>
        </div>
        <div class="card click option" data-scan="full">
          <div class="ic">${icon('drive')}</div><h3>Full scan</h3>
          <div class="muted">Every program, script, document and archive on all drives. Takes a while.</div>
        </div>
        <div class="card click option" data-go="analyze">
          <div class="ic">${icon('microscope')}</div><h3>Check one file</h3>
          <div class="muted">Deep Analysis of a single file without running it.</div>
        </div>
      </div>
      <div class="section"><h2>Engines</h2><div class="grid3" id="h-engines"></div></div>
      <div class="section"><div class="row"><h2 style="margin:0">Recent scans</h2></div><div class="card" style="margin-top:12px" id="h-scans"></div></div>`;
    el.addEventListener('click', (e) => {
      const s = e.target.closest('[data-scan]');
      if (s) { Pages.scan.start(s.dataset.scan); return; }
      const g = e.target.closest('[data-go]');
      if (g) App.go(g.dataset.go);
      const u = e.target.closest('#h-update');
      if (u) Pages.settings.updateDefs(u);
      const w = e.target.closest('#h-watch');
      if (w) attempt(async () => { App.settings = await call('settings.set', { watch_while_open: !App.status.watch.running }); App.poll(); });
    });
    this.onStatus();
    this.loadScans();
  },

  async loadScans() {
    const h = await attempt(() => call('history.list'));
    if (!h || !this.el?.isConnected) return;
    const scans = h.scans.slice(0, 5);
    $('#h-scans', this.el).innerHTML = scans.length ? `<div class="list">${scans.map((s) => {
      const n = s.threats + s.suspicious;
      const cls = s.threats ? 'threat' : s.suspicious ? 'suspicious' : 'ok';
      return `<div class="item"><div class="ico ${cls}">${icon(n ? 'shieldAlert' : 'shieldOk')}</div>
        <div><div class="title">${esc({ quick: 'Quick scan', full: 'Full scan', custom: 'Custom scan' }[s.kind])}${s.phase === 'cancelled' ? ' <span class="badge">Cancelled</span>' : ''}</div>
        <div class="meta">${s.scanned.toLocaleString()} files · ${fmtDuration(s.elapsed)} · ${fmtWhen(s.finished)}</div></div>
        <div>${n ? `<span class="badge ${cls}">${n} found</span>` : '<span class="badge ok">Clean</span>'}</div></div>`;
    }).join('')}</div>` : `<div class="empty">${icon('scan')}<div>No scans yet. A quick scan takes a few minutes.</div></div>`;
  },

  onStatus() {
    const s = App.status;
    if (!s || !this.el?.isConnected) return;
    const sum = s.summary;
    const scan = App.scan;
    const scanning = scan && ['starting', 'loading-signatures', 'scanning'].includes(scan.phase);
    const age = sum.signature_age_days;
    let cls = '', ic = 'shieldOk', title = 'Your PC looks protected', text = '', btn = '';
    if (sum.open_threats) {
      cls = 'danger'; ic = 'shieldAlert';
      title = `${sum.open_threats} threat${sum.open_threats > 1 ? 's' : ''} need${sum.open_threats > 1 ? '' : 's'} your attention`;
      text = 'Review them and move them to quarantine.';
      btn = '<button class="btn primary lg" data-go="detections">Review now</button>';
    } else if (sum.open_suspicious) {
      cls = 'warn'; ic = 'alert';
      title = `${sum.open_suspicious} suspicious item${sum.open_suspicious > 1 ? 's' : ''} to review`;
      text = 'Not proven harmful. Check the details, or ask the assistant to explain.';
      btn = '<button class="btn primary lg" data-go="detections">Review</button>';
    } else if (scanning) {
      cls = 'busy'; ic = 'scan';
      title = 'Scanning…';
      text = `${scan.scanned.toLocaleString()} files checked so far`;
      btn = '<button class="btn lg" data-go="scan">View progress</button>';
    } else if (!sum.last_scan) {
      cls = 'warn'; ic = 'shield';
      title = 'Run your first scan';
      text = 'Nothing has been checked yet. A quick scan looks at the places malware usually hides.';
      btn = '<button class="btn primary lg" data-scan="quick">Quick scan</button>';
    } else {
      text = `Last scan ${sum.last_scan.when}: ${sum.last_scan.files.toLocaleString()} files, nothing needs action.`;
      btn = '<button class="btn primary lg" data-scan="quick">Quick scan</button>';
    }
    if (!sum.open_threats && !scanning && age != null && age > 14) {
      text += ` Malware signatures are ${Math.round(age)} days old. Update them in Settings.`;
      if (!cls) cls = 'warn';
    }
    $('#h-hero', this.el).innerHTML = `<div class="card hero ${cls}"><div class="hero-icon">${icon(ic)}</div>
      <div><div class="hero-title">${esc(title)}</div><div class="hero-text">${esc(text)}</div></div><div>${btn}</div></div>`;

    const e = s.engines;
    const sig = e.clamav;
    const sigState = !sig.installed ? 'Not installed' : !sig.database ? 'No database' : { off: 'Sleeping', loading: 'Loading…', ready: 'Loaded', error: 'Error' }[sig.state];
    const ai = s.ai;
    const aiReady = ai.runtime && ai.models.length;
    $('#h-engines', this.el).innerHTML = `
      <div class="card stat"><div class="stat-label">${icon('shield', '').replace('<svg', '<svg width="14" height="14"')} Malware signatures</div>
        <div class="stat-value">${age != null ? `${Math.round(age)} days old` : '-'}</div>
        <div class="stat-note">ClamAV · ${esc(sigState)}${sig.state === 'off' ? ' (loads when scanning)' : ''}</div>
        <button class="btn sm" id="h-update" style="margin-top:10px">${icon('refresh')}Update</button></div>
      <div class="card stat"><div class="stat-label">${icon('eye', '').replace('<svg', '<svg width="14" height="14"')} Live watch</div>
        <div class="stat-value">${s.watch.running ? 'On' : 'Off'}</div>
        <div class="stat-note">${s.watch.running ? `Watching ${s.watch.folders.length} folder${s.watch.folders.length === 1 ? '' : 's'} while the app is open` : 'New downloads are not checked automatically'}</div>
        <button class="btn sm" id="h-watch" style="margin-top:10px">${s.watch.running ? 'Turn off' : 'Turn on'}</button></div>
      <div class="card stat"><div class="stat-label">${icon('sparkle', '').replace('<svg', '<svg width="14" height="14"')} Local AI assistant</div>
        <div class="stat-value">${aiReady ? ({ ready: 'Loaded', loading: 'Loading…', error: 'Error' }[ai.state] || 'Ready to load') : 'Not set up'}</div>
        <div class="stat-note">${aiReady ? `${esc(ai.models.find((m) => m.file === ai.model)?.file || ai.models[0].file)}` : 'Add a .gguf model to the models folder'}</div>
        <button class="btn sm" data-go="assistant" style="margin-top:10px">Open assistant</button></div>`;
  },
};

function greeting() {
  const h = new Date().getHours();
  return h < 5 ? 'Good evening' : h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
}
