'use strict';

Pages.analyze = {
  report: null,
  render(el, arg) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>Deep Analysis</h1>
        <p class="sub">A close look at one file: what it is, who signed it, and what it is able to do. The file is never run.</p></div></div>
      <div class="drop" id="a-drop">${icon('microscope')}<div><b>Drop a file here</b> or click to choose one</div></div>
      <div id="a-out" class="section"></div>`;
    const drop = $('#a-drop', el);
    drop.addEventListener('click', async () => { const p = await window.wardline.pickFiles(); if (p.length) this.run(p[0]); });
    drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', (e) => {
      e.preventDefault(); drop.classList.remove('over');
      const f = e.dataTransfer.files[0];
      if (f) this.run(window.wardline.pathForFile(f));
    });
    $('#a-out', el).addEventListener('click', (e) => this.onClick(e));
    if (arg?.path) this.run(arg.path);
    else if (this.report) this.show(this.report);
  },

  async run(path) {
    const out = $('#a-out', this.el);
    out.innerHTML = `<div class="card"><div class="row">${icon('refresh', 'spin').replace('<svg', '<svg width="18" height="18"')}<b>Analysing</b><span class="muted mono small">${esc(shortPath(path, 80))}</span></div>
      <div class="muted small" style="margin-top:6px">If malware signatures are not loaded yet this takes 10-30 seconds the first time.</div></div>`;
    const r = await attempt(() => call('analyze.file', { path }), 'Analysis failed');
    if (!this.el?.isConnected) return;
    if (!r) { out.innerHTML = ''; return; }
    this.report = r;
    this.show(r);
  },

  show(r) {
    const v = r.verdict;
    const sig = r.signer || {};
    const sigText = sig.status === 'Valid' ? `Signed by ${(sig.signer || '').replace(/^CN=/, '').split(',')[0]}${sig.type === 'Catalog' ? ' (Windows catalog)' : ''}` :
      sig.status === 'NotSigned' ? 'Not digitally signed' : sig.status ? `Signature problem: ${sig.status}` : (r.pe ? 'Unknown' : 'Not applicable');
    const cls = v.verdict === 'threat' ? 'danger' : v.verdict === 'suspicious' ? 'warn' : '';
    const sandbox = App.status?.sandbox;
    const pe = r.pe;
    $('#a-out', this.el).innerHTML = `
      <div class="card hero ${cls}">
        <div class="hero-icon">${icon(v.verdict === 'clean' ? 'shieldOk' : 'shieldAlert')}</div>
        <div style="min-width:0"><div class="hero-title">${esc(r.name)}</div>
          <div class="hero-text">${v.verdict === 'clean' ? 'No engine flagged this file.' : esc(v.title)}${!r.signatures_used ? ' (ClamAV signatures were not available.)' : ''}</div></div>
        <div class="row">${verdictBadge(v.verdict)}</div>
      </div>
      <div class="row wrap" style="margin:14px 0">
        <button class="btn primary" data-a="ask">${icon('sparkle')}Ask AI about this file</button>
        <button class="btn" data-a="show">${icon('folder')}Show in folder</button>
        ${sandbox ? `<button class="btn" data-a="sandbox">${icon('box')}Open in Windows Sandbox</button>` : ''}
      </div>
      ${sandbox ? '' : `<div class="notice" style="margin-bottom:14px">${icon('info')}<div><b>Why there is no "run in sandbox" button.</b> Safely running unknown programs needs Windows Sandbox (a throw-away virtual PC), which only Windows 11 Pro, Enterprise and Education include. On this PC, Wardline analyses files without running them, which is safe for any file.</div></div>`}
      <div class="grid2">
        <div class="card"><h2>File</h2><dl class="kv">
          <dt>Path</dt><dd class="mono break selectable">${esc(r.path)}</dd>
          <dt>Size</dt><dd>${fmtBytes(r.size)}</dd>
          <dt>Signature</dt><dd>${esc(sigText)}</dd>
          <dt>Entropy</dt><dd>${r.entropy} / 8 ${r.entropy > 7.2 ? '<span class="badge suspicious">compressed or encrypted</span>' : ''}</dd>
          <dt>SHA-256</dt><dd class="mono break selectable">${esc(r.sha256)}</dd>
          <dt>MD5</dt><dd class="mono break selectable">${esc(r.md5)}</dd>
          ${pe ? `<dt>Type</dt><dd>${esc(pe.type)}, ${esc(pe.arch)}</dd><dt>Compiled</dt><dd>${esc(pe.compiled)}</dd>
          <dt>Imports</dt><dd>${pe.import_count} functions from ${Object.keys(pe.imports).length} libraries</dd>` : ''}
        </dl></div>
        <div class="card"><h2>Findings</h2>
          ${(v.detections || []).length ? `<h3>Detections</h3><ul class="notes">${v.detections.map((d) => `<li><b>${esc(d.engine)}</b>: ${esc(d.description || d.name)}</li>`).join('')}</ul>` : '<div class="muted">No signature or rule matched.</div>'}
          ${(v.notes || []).length ? `<h3 style="margin-top:12px">Observations</h3><ul class="notes">${v.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
          ${v.ml_score != null ? `<div class="small muted" style="margin-top:12px">Machine-learning score: ${Math.round(v.ml_score * 100)}% (a weak signal on its own)</div>` : ''}
        </div>
      </div>
      ${r.capabilities.length ? `<div class="card section"><h2>What this program can do</h2>
        <p class="muted small" style="margin-top:-6px">Based on the Windows functions it imports. Many normal programs use these too; they matter in combination.</p>
        <table class="tbl"><tbody>${r.capabilities.map((c) => `<tr><td style="width:190px"><b>${esc(c.group)}</b></td><td class="mono small faint">${c.apis.map(esc).join(', ')}</td></tr>`).join('')}</tbody></table></div>` : ''}
      ${pe ? `<div class="card section"><h2>Sections</h2><table class="tbl"><thead><tr><th>Name</th><th>Size</th><th>Entropy</th><th></th><th>Flags</th></tr></thead><tbody>
        ${pe.sections.map((s) => `<tr><td class="mono">${esc(s.name)}</td><td>${fmtBytes(s.raw_size)}</td><td>${s.entropy.toFixed(2)}</td>
          <td style="width:30%"><div class="bar ${s.entropy > 7.2 ? 'hi' : s.entropy > 6.8 ? 'mid' : ''}"><i style="width:${(s.entropy / 8) * 100}%"></i></div></td>
          <td class="small muted">${[s.executable && 'code', s.writable && 'writable'].filter(Boolean).join(', ') || '-'}</td></tr>`).join('')}</tbody></table></div>` : ''}
      ${r.strings.length ? `<div class="card section"><h2>Interesting text inside</h2><table class="tbl"><tbody>
        ${r.strings.slice(0, 40).map((s) => `<tr><td style="width:140px" class="muted small">${esc(s.kind)}</td><td class="mono small break selectable">${esc(s.value)}</td></tr>`).join('')}</tbody></table></div>` : ''}
      <div class="faint small section">Analysis took ${r.elapsed}s.</div>`;
  },

  async onClick(e) {
    const b = e.target.closest('[data-a]');
    if (!b || !this.report) return;
    const r = this.report;
    if (b.dataset.a === 'show') window.wardline.showInFolder(r.path);
    if (b.dataset.a === 'ask') {
      App.chat.attach = [];
      App.go('assistant', { prompt: `I ran Deep Analysis on "${r.name}". Explain the report in plain language: is it likely safe, and what should I do?` });
    }
    if (b.dataset.a === 'sandbox') {
      const ok = await confirmDialog({ title: 'Open in Windows Sandbox?', text: 'A disposable virtual PC opens with networking off. The file is copied to its desktop (read-only). Everything inside is erased when you close the sandbox.', ok: 'Open sandbox' });
      if (ok && await attempt(() => call('sandbox.open', { path: r.path }), 'Could not open sandbox')) toast('Windows Sandbox is starting', 'The file is in the "Sample" folder on its desktop.');
    }
  },
};
