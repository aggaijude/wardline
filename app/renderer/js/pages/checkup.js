'use strict';

Pages.checkup = {
  data: null,
  render(el) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>Security Checkup</h1>
        <p class="sub">Wardline protects only while it is open, so Windows' own always-on defences matter. This checks them, and lists everything that starts with Windows. Nothing is changed.</p></div>
        <button class="btn primary" id="k-run">${icon('refresh')}Run checkup</button></div>
      <div id="k-out"></div>`;
    $('#k-run', el).addEventListener('click', () => this.run());
    $('#k-out', el).addEventListener('click', (e) => this.onClick(e));
    if (this.data) this.show(); else this.run();
  },

  async run() {
    const btn = $('#k-run', this.el);
    btn.disabled = true;
    $('#k-out', this.el).innerHTML = `<div class="card"><div class="row">${icon('refresh', 'spin').replace('<svg', '<svg width="18" height="18"')}<b>Checking Windows settings and startup programs…</b></div></div>`;
    const r = await attempt(() => call('checkup.run'), 'Checkup failed');
    if (!this.el?.isConnected) return;
    btn.disabled = false;
    if (r) { this.data = r; this.show(); } else $('#k-out', this.el).innerHTML = '';
  },

  show() {
    const { checks, startup } = this.data;
    const bad = checks.filter((c) => c.status === 'bad').length;
    const warn = checks.filter((c) => c.status === 'warn').length;
    const cls = bad ? 'danger' : warn ? 'warn' : '';
    const title = bad ? `${bad} important setting${bad > 1 ? 's are' : ' is'} off` : warn ? `${warn} thing${warn > 1 ? 's' : ''} could be safer` : 'Windows protections look good';
    const ic = { ok: ['ok', 'check'], warn: ['suspicious', 'alert'], bad: ['threat', 'shieldAlert'], unknown: ['', 'info'] };
    const sigBadge = (s) => ({ valid: '<span class="badge ok">Signed</span>', unsigned: '<span class="badge suspicious">Unsigned</span>', invalid: '<span class="badge threat">Bad signature</span>', missing: '<span class="badge">File missing</span>' }[s] || '<span class="badge">Script / other</span>');
    $('#k-out', this.el).innerHTML = `
      <div class="card hero ${cls}"><div class="hero-icon">${icon(bad || warn ? 'shieldAlert' : 'shieldOk')}</div>
        <div><div class="hero-title">${esc(title)}</div><div class="hero-text">${checks.length} checks · ${startup.length} startup programs</div></div>
        <div>${bad || warn ? `<button class="btn" data-a="ask-all">${icon('sparkle')}Ask AI what to fix first</button>` : ''}</div></div>
      <div class="card section"><h2>Windows protections</h2><div class="list">
        ${checks.map((c) => `<div class="item"><div class="ico ${ic[c.status][0]}">${icon(ic[c.status][1])}</div>
          <div style="min-width:0"><div class="title">${esc(c.title)}</div><div class="meta" style="white-space:normal">${esc(c.detail)}</div>
          ${c.fix ? `<div class="small" style="margin-top:3px"><b>How to fix:</b> ${esc(c.fix)}</div>` : ''}</div>
          <div>${c.status === 'ok' ? '<span class="badge ok">Good</span>' : c.status === 'bad' ? '<span class="badge threat">Fix</span>' : c.status === 'warn' ? '<span class="badge suspicious">Review</span>' : '<span class="badge">Unknown</span>'}</div></div>`).join('')}
      </div></div>
      <div class="card section"><h2>Starts with Windows</h2>
        <p class="muted small" style="margin-top:-6px">Malware usually adds itself here. Unsigned entries are not necessarily bad, but are worth a look.</p>
        ${startup.length ? `<table class="tbl"><thead><tr><th>Name</th><th>Command</th><th>Where</th><th></th><th></th></tr></thead><tbody>
          ${startup.map((s, i) => `<tr><td><b>${esc(s.name)}</b></td><td class="mono small break selectable" style="max-width:340px">${esc(s.command)}</td>
            <td class="small muted">${esc(s.where)}</td><td>${sigBadge(s.signature)}</td>
            <td style="white-space:nowrap">${s.path ? `<button class="btn sm" data-a="scan" data-i="${i}">Scan</button> ` : ''}<button class="btn sm ghost" data-a="ask" data-i="${i}">Ask AI</button></td></tr>`).join('')}
        </tbody></table>` : '<div class="muted">Nothing starts automatically.</div>'}
      </div>`;
  },

  onClick(e) {
    const b = e.target.closest('[data-a]');
    if (!b) return;
    const s = this.data.startup[+b.dataset.i];
    if (b.dataset.a === 'scan') Pages.scan.start('custom', [s.path]);
    if (b.dataset.a === 'ask') { App.chat.attach = []; App.go('assistant', { prompt: `Is the startup entry "${s.name}" (${s.command}, ${s.signature || 'not a program file'}) something I should worry about? What is it likely to be?` }); }
    if (b.dataset.a === 'ask-all') { App.chat.attach = []; App.go('assistant', { prompt: 'I just ran the Security Checkup. Which problems should I fix first, and how?' }); }
  },
};
