'use strict';

/* Shared detection card, used by Detections and Scan pages. */
function findingCard(f) {
  const open = f.status === 'open';
  const strong = (f.detections || []).map((d) => `<li><b>${esc(d.engine)}</b>: ${esc(d.description || d.name)}${d.family ? ` <span class="faint">(${esc(d.family)})</span>` : ''}</li>`).join('');
  const weak = (f.notes || []).map((n) => `<li>${esc(n)}</li>`).join('');
  return `<div class="finding" data-fid="${esc(f.id)}">
    <div class="finding-head">
      <div class="ico ${esc(f.verdict)}">${icon(f.verdict === 'threat' ? 'shieldAlert' : 'alert')}</div>
      <div style="min-width:0">
        <div class="row" style="gap:8px"><span class="title" style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(f.name)}</span>${verdictBadge(f.verdict)} ${statusBadge(f.status)}</div>
        <div class="muted small" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(f.title)}</div>
      </div>
      <div class="actions row" style="gap:6px">
        ${open ? `<button class="btn sm primary" data-act="quarantine">${icon('vault')}Quarantine</button>` : ''}
        <button class="btn sm" data-act="ask">${icon('sparkle')}Ask AI</button>
      </div>
    </div>
    <div class="finding-body">
      <dl class="kv">
        <dt>Location</dt><dd class="mono break selectable">${esc(f.path)}</dd>
        <dt>Found</dt><dd>${fmtWhen(f.found_at)} · ${esc(f.source || '')}</dd>
        <dt>Size</dt><dd>${fmtBytes(f.size)}</dd>
        ${f.sha256 ? `<dt>SHA-256</dt><dd class="mono break selectable">${esc(f.sha256)}</dd>` : ''}
        ${f.ml_score != null ? `<dt>ML score</dt><dd>${Math.round(f.ml_score * 100)}% <span class="faint">(one weak signal, never decisive)</span></dd>` : ''}
        ${f.action_error ? `<dt>Problem</dt><dd style="color:var(--danger)">${esc(f.action_error)}</dd>` : ''}
      </dl>
      ${strong ? `<h3 style="margin-top:14px">Why it was flagged</h3><ul class="notes">${strong}</ul>` : ''}
      ${weak ? `<h3 style="margin-top:14px">Other observations</h3><ul class="notes">${weak}</ul>` : ''}
      <div class="row wrap" style="margin-top:16px">
        <button class="btn sm" data-act="show">${icon('folder')}Show in folder</button>
        <button class="btn sm" data-act="analyze">${icon('microscope')}Deep Analysis</button>
        ${open ? `<span class="spacer"></span><button class="btn sm ghost" data-act="dismiss">Dismiss</button><button class="btn sm" data-act="allow">${icon('check')}Allow file</button>` : ''}
      </div>
    </div>
  </div>`;
}

function bindFindingCards(root, getList, after) {
  root.addEventListener('click', async (e) => {
    const card = e.target.closest('.finding');
    if (!card) return;
    const f = getList().find((x) => x.id === card.dataset.fid);
    if (!f) return;
    const btn = e.target.closest('[data-act]');
    if (!btn) { if (e.target.closest('.finding-head')) card.classList.toggle('open'); return; }
    const act = btn.dataset.act;
    if (act === 'ask') return App.askAI(f);
    if (act === 'show') return window.wardline.showInFolder(f.path);
    if (act === 'analyze') return App.go('analyze', { path: f.path });
    btn.disabled = true;
    const r = await App.findingAction(f, act);
    btn.disabled = false;
    if (r) { Object.assign(f, r); after && after(); }
  });
}

Pages.detections = {
  filter: 'open',
  list: [],
  render(el) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>Detections</h1><p class="sub">Everything Wardline flagged. Nothing is deleted without you deciding.</p></div>
        <div class="seg" id="d-filter">
          <button data-f="open">Needs action</button><button data-f="all">All</button>
        </div></div>
      <div id="d-list"></div>`;
    $('#d-filter', el).addEventListener('click', (e) => {
      const b = e.target.closest('[data-f]');
      if (b) { this.filter = b.dataset.f; this.load(); }
    });
    bindFindingCards($('#d-list', el), () => this.list, () => this.load());
    this.load();
  },
  async load() {
    $$('#d-filter button', this.el).forEach((b) => b.classList.toggle('on', b.dataset.f === this.filter));
    const all = await attempt(() => call('findings.list', {}));
    if (!all || !this.el?.isConnected) return;
    this.list = this.filter === 'open' ? all.filter((f) => f.status === 'open') : all;
    $('#d-list', this.el).innerHTML = this.list.length ? this.list.map(findingCard).join('') :
      `<div class="card empty">${icon('shieldOk')}<div>${this.filter === 'open' ? 'Nothing needs your attention.' : 'No detections yet.'}</div></div>`;
  },
};
