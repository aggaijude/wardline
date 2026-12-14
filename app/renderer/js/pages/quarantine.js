'use strict';

Pages.quarantine = {
  render(el) {
    this.el = el;
    el.innerHTML = `
      <div class="page-head"><div><h1>Quarantine</h1>
        <p class="sub">Quarantined files are stored encoded, so they cannot run. Restore one only if you are sure it is safe.</p></div></div>
      <div class="card" id="q-list"></div>`;
    el.addEventListener('click', (e) => this.onClick(e));
    this.load();
  },
  async load() {
    const items = await attempt(() => call('quarantine.list'));
    if (!items || !this.el?.isConnected) return;
    this.items = items;
    $('#q-list', this.el).innerHTML = items.length ? `<div class="list">${items.map((i) => `
      <div class="item" data-id="${esc(i.id)}">
        <div class="ico ${i.verdict === 'threat' ? 'threat' : 'suspicious'}">${icon('vault')}</div>
        <div style="min-width:0"><div class="title">${esc(i.name)} ${verdictBadge(i.verdict)}</div>
          <div class="meta">${esc(i.title)}</div>
          <div class="meta mono">${esc(shortPath(i.path, 90))} · ${fmtBytes(i.size)} · ${fmtWhen(i.time)}</div></div>
        <div class="actions"><button class="btn sm" data-a="restore">${icon('restore')}Restore</button>
          <button class="btn sm danger" data-a="delete">${icon('trash')}Delete</button></div>
      </div>`).join('')}</div>` : `<div class="empty">${icon('vault')}<div>Quarantine is empty.</div></div>`;
  },
  async onClick(e) {
    const b = e.target.closest('[data-a]');
    if (!b) return;
    const id = b.closest('[data-id]').dataset.id;
    const item = this.items.find((i) => i.id === id);
    if (b.dataset.a === 'restore') {
      const ok = await confirmDialog({ title: 'Restore this file?', text: `"${item.name}" will go back to ${item.path}. If it really is malware it could harm your PC when opened.`, ok: 'Restore', danger: true });
      if (!ok) return;
      const r = await attempt(() => call('quarantine.restore', { id }), 'Restore failed');
      if (r) toast('File restored', r.path, 'ok');
    } else {
      const ok = await confirmDialog({ title: 'Delete permanently?', text: `"${item.name}" will be erased for good. This cannot be undone.`, ok: 'Delete', danger: true });
      if (!ok) return;
      if (await attempt(() => call('quarantine.delete', { id }), 'Delete failed')) toast('Deleted', item.name);
    }
    this.load();
    App.poll();
  },
};
