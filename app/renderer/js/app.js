/* App shell: navigation, shared state, core events, resource meter. */
'use strict';

const Pages = {};

const App = {
  page: 'home',
  status: null,        // last core status
  metrics: null,       // electron process metrics
  settings: null,
  scan: null,          // live scan snapshot
  scanFindings: [],    // findings from the current/last scan
  chat: { messages: [], streaming: null, attach: [] },  // memory only, never saved
  handlers: [],

  NAV: [
    ['home', 'Home', 'home'],
    ['scan', 'Scan', 'scan'],
    ['detections', 'Detections', 'alert'],
    ['quarantine', 'Quarantine', 'vault'],
    ['analyze', 'Deep Analysis', 'microscope'],
    ['checkup', 'Security Checkup', 'clipboard'],
    ['assistant', 'Assistant', 'chat'],
    ['settings', 'Settings', 'settings'],
  ],

  renderNav() {
    const open = this.status?.summary ? this.status.summary.open_threats + this.status.summary.open_suspicious : 0;
    $('#nav').innerHTML = this.NAV.map(([id, label, ic]) => `
      <button data-page="${id}" class="${this.page === id ? 'active' : ''}" aria-current="${this.page === id ? 'page' : 'false'}">
        ${icon(ic)}<span>${label}</span>
        ${id === 'detections' && open ? `<span class="badge accent">${open}</span>` : ''}
        ${id === 'scan' && this.scan && ['loading-signatures', 'scanning', 'starting'].includes(this.scan.phase) ? '<span class="dot busy badge" style="border:0;background:none;padding:0"></span>' : ''}
      </button>`).join('');
  },

  go(page, arg) {
    if (!Pages[page]) return;
    if (Pages[this.page]?.leave) Pages[this.page].leave();
    this.page = page;
    this.renderNav();
    const main = $('#main');
    main.scrollTop = 0;
    main.innerHTML = '<div class="page"></div>';
    Pages[page].render($('.page', main), arg);
  },

  refreshPage() {
    const p = Pages[this.page];
    if (p?.onStatus) p.onStatus();
  },

  renderResources() {
    const s = this.status;
    if (!s) return;
    const core = s.resources?.total || 0;
    const shell = this.metrics?.total || 0;
    const ai = s.ai || {};
    const sig = s.engines?.clamav || {};
    const aiCls = ai.state === 'ready' ? 'on' : ai.state === 'loading' ? 'busy' : ai.state === 'error' ? 'err' : '';
    const sigCls = sig.state === 'ready' ? 'on' : sig.state === 'loading' ? 'busy' : sig.state === 'error' ? 'err' : '';
    $('#res').innerHTML = `
      <div class="res-row"><span>Memory in use</span><strong>${fmtBytes(core + shell)}</strong></div>
      <div class="res-dots">
        <span class="dot ${aiCls}">AI ${ai.state === 'ready' ? 'loaded' : ai.state === 'loading' ? 'loading' : 'off'}</span>
        <span class="dot ${sigCls}">Signatures ${sig.state === 'ready' ? 'loaded' : sig.state === 'loading' ? 'loading' : 'off'}</span>
        <span class="dot ${s.watch?.running ? 'on' : ''}">Live watch</span>
      </div>`;
  },

  async poll() {
    try {
      const [st, m] = await Promise.all([call('status'), window.wardline.metrics()]);
      this.status = st;
      this.metrics = m;
      if (st.scan && (!this.scan || this.scan.id === st.scan.id)) this.scan = st.scan;
      this.renderNav();
      this.renderResources();
      this.refreshPage();
    } catch { /* core restarting */ }
  },

  onCoreEvent(msg) {
    const { event, data } = msg;
    if (event === 'scan.progress' || event === 'scan.done') {
      if (!this.scan || this.scan.id !== data.id) this.scanFindings = [];
      this.scan = data;
      if (event === 'scan.done') {
        const n = data.threats + data.suspicious;
        if (data.phase === 'done') toast('Scan finished', n ? `${n} item${n > 1 ? 's' : ''} found in ${data.scanned.toLocaleString()} files` : `No threats in ${data.scanned.toLocaleString()} files`, n ? 'suspicious' : 'ok');
        else if (data.phase === 'cancelled') toast('Scan cancelled', `${data.scanned.toLocaleString()} files checked`);
        this.poll();
      }
      this.renderNav();
    }
    if (event === 'scan.finding') this.scanFindings.unshift(data);
    if (event === 'watch.alert') {
      const quarantined = data.status === 'quarantined';
      toast(data.verdict === 'threat' ? 'Threat blocked' : 'Suspicious file', `${data.name}: ${quarantined ? 'moved to quarantine' : data.title}`, data.verdict);
      this.poll();
    }
    if (event === 'core.down') this.showCoreDown(data);
    if (event === 'ready') { $('.overlay-down')?.remove(); this.poll(); }
    for (const h of this.handlers) h(msg);
  },

  on(fn) { this.handlers.push(fn); return () => { this.handlers = this.handlers.filter((h) => h !== fn); }; },

  showCoreDown(data) {
    if ($('.overlay-down')) return;
    const el = document.createElement('div');
    el.className = 'overlay-down';
    el.innerHTML = `<div class="card" style="max-width:440px;text-align:center">
      <div class="hero-icon" style="margin:0 auto 12px;background:var(--danger-soft);color:var(--danger)">${icon('power')}</div>
      <h2>The scanning engine stopped</h2>
      <p class="muted">Wardline's engine process ended unexpectedly${data?.code != null ? ` (code ${esc(data.code)})` : ''}. Nothing is running in the background. You can restart it or close the app.</p>
      <div class="row" style="justify-content:center;margin-top:14px">
        <button class="btn" id="cd-logs">Open logs</button>
        <button class="btn primary" id="cd-restart">Restart engine</button>
      </div></div>`;
    document.body.appendChild(el);
    $('#cd-logs').onclick = () => window.wardline.openLogs();
    $('#cd-restart').onclick = async () => { $('#cd-restart').disabled = true; await window.wardline.restartCore(); };
  },

  async applyTheme(mode) {
    const dark = await window.wardline.setTheme(mode || 'system');
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  },

  // Shared action helpers ------------------------------------------------
  async findingAction(f, action) {
    if (action === 'allow') {
      const ok = await confirmDialog({ title: 'Allow this file?', text: `Wardline will stop flagging "${f.name}" (this exact version). Only do this if you trust where it came from.`, ok: 'Allow file' });
      if (!ok) return null;
    }
    const r = await attempt(() => call('findings.action', { id: f.id, action }), 'Action failed');
    if (r) {
      const msg = { quarantine: 'Moved to quarantine', allow: 'File allowed', dismiss: 'Dismissed' }[action];
      toast(msg, f.name, action === 'quarantine' ? 'ok' : '');
      this.poll();
    }
    return r;
  },

  askAI(finding) {
    this.chat.attach = [finding];
    this.go('assistant', { prompt: `Explain the ${finding.verdict} detection for "${finding.name}". What does it mean and what should I do?` });
  },
};
