'use strict';

Pages.assistant = {
  render(el, arg) {
    this.el = el;
    el.classList.add('chat');
    el.innerHTML = `
      <div class="chat-head" style="display:block">
        <div class="row"><h1 style="font-size:24px">Assistant</h1><span class="spacer"></span>
          <span class="small muted">Effort</span><div class="seg" id="c-effort" role="radiogroup" aria-label="AI effort"></div></div>
        <div class="row small" style="margin-top:6px;gap:16px"><span class="muted" id="c-model"></span><span class="spacer"></span><span class="faint" id="c-effort-note"></span></div>
      </div>
      <div class="chat-log" id="c-log" aria-live="polite"></div>
      <div>
        <div class="composer">
          <div class="row wrap" id="c-attach" style="margin-bottom:6px"></div>
          <textarea id="c-input" rows="1" placeholder="Ask about a detection, an error message, or anything security related…"></textarea>
          <div class="composer-row">
            <span class="small faint">Runs on this PC. Nothing is sent online, and chats are not saved.</span>
            <span class="spacer"></span>
            <button class="btn sm ghost" id="c-clear" title="Clear conversation">Clear</button>
            <button class="btn sm primary" id="c-send">${icon('send')}Send</button>
          </div>
        </div>
      </div>`;
    const input = $('#c-input', el);
    input.addEventListener('input', () => { input.style.height = 'auto'; input.style.height = Math.min(180, input.scrollHeight) + 'px'; });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); this.send(); }
    });
    $('#c-send', el).addEventListener('click', () => (App.chat.streaming ? this.stop() : this.send()));
    $('#c-clear', el).addEventListener('click', () => { if (!App.chat.streaming) { App.chat.messages = []; App.chat.attach = []; this.renderLog(); this.renderAttach(); } });
    $('#c-effort', el).addEventListener('click', (e) => this.setEffort(e.target.closest('[data-e]')?.dataset.e));
    el.addEventListener('click', (e) => {
      const s = e.target.closest('[data-suggest]');
      if (s) { input.value = s.dataset.suggest; this.send(); }
      const x = e.target.closest('[data-unattach]');
      if (x) { App.chat.attach = App.chat.attach.filter((f) => f.id !== x.dataset.unattach); this.renderAttach(); }
      if (e.target.closest('a[href="#"]')) e.preventDefault();
      if (e.target.closest('#c-unload')) attempt(() => call('ai.unload')).then(() => App.poll());
      if (e.target.closest('#c-load')) { attempt(() => call('ai.load'), 'Could not load model').then(() => App.poll()); App.poll(); }
    });
    this.renderHead();
    this.renderLog();
    this.renderAttach();
    if (arg?.prompt && !App.chat.streaming) { input.value = arg.prompt; this.send(); }
    else input.focus();
  },

  // Streaming events are handled globally (registered in boot.js) so a reply
  // keeps arriving even while another page is open.
  leave() { this.el?.classList.remove('chat'); },

  onStatus() { this.renderHead(); },

  renderHead() {
    if (!this.el?.isConnected || !App.status) return;
    const ai = App.status.ai;
    const eff = App.settings?.ai_effort || 'medium';
    const e = ai.effort[eff];
    $('#c-effort', this.el).innerHTML = ['low', 'medium', 'high', 'max'].map((k) =>
      `<button data-e="${k}" role="radio" aria-checked="${k === eff}" class="${k === eff ? 'on' : ''}">${ai.effort[k].label}</button>`).join('');
    const note = $('#c-effort-note', this.el);
    note.textContent = `${e.threads} CPU threads · ${e.ctx.toLocaleString()} context · replies up to ${e.max_tokens} tokens`;
    note.title = e.blurb;
    let line;
    if (!ai.runtime) line = '<span style="color:var(--danger)">AI runtime is missing (runtime/llama).</span>';
    else if (!ai.models.length) line = '<span style="color:var(--warn)">No model found. Put a .gguf file in the models folder.</span>';
    else {
      const name = ai.model || (ai.models.find((m) => m.file === App.settings?.ai_model) || ai.models[0]).file;
      const st = { off: 'not loaded (loads on your first message)', loading: 'loading…', ready: `loaded · ${fmtBytes(ai.memory)} RAM`, error: `error: ${ai.error}` }[ai.state];
      line = `${esc(name)} · ${esc(st)} ${ai.state === 'ready' && !ai.busy ? '· <a href="#" id="c-unload">Unload</a>' : ''}${ai.state === 'off' ? '· <a href="#" id="c-load">Load now</a>' : ''}`;
    }
    $('#c-model', this.el).innerHTML = line;
  },

  async setEffort(level) {
    if (!level || App.chat.streaming) return;
    App.settings = await attempt(() => call('settings.set', { ai_effort: level }));
    this.renderHead();
    App.poll();
  },

  renderAttach() {
    if (!this.el?.isConnected) return;
    $('#c-attach', this.el).innerHTML = App.chat.attach.map((f) =>
      `<span class="attach">${icon(f.verdict === 'threat' ? 'shieldAlert' : 'alert').replace('<svg', '<svg width="13" height="13"')} ${esc(f.name)}<button data-unattach="${esc(f.id)}" aria-label="Remove">${icon('x').replace('<svg', '<svg width="11" height="11"')}</button></span>`).join('');
    $('#c-attach', this.el).style.display = App.chat.attach.length ? '' : 'none';
  },

  renderLog() {
    if (!this.el?.isConnected) return;
    const log = $('#c-log', this.el);
    const msgs = App.chat.messages;
    if (!msgs.length) {
      const open = App.status?.summary ? App.status.summary.open_threats + App.status.summary.open_suspicious : 0;
      log.innerHTML = `<div class="welcome">
        <div class="hero-icon" style="margin:0 auto 14px;background:var(--accent-soft);color:var(--accent)">${icon('sparkle')}</div>
        <div class="hero-title">How can I help?</div>
        <p class="muted">I can see Wardline's scan results and detections, and explain them in plain words.</p>
        <div class="suggest">
          ${open ? '<button data-suggest="Go through my current detections. Which ones matter and what should I do?">Explain my current detections</button>' : '<button data-suggest="Is my PC safe based on my latest scan?">Is my PC safe based on my latest scan?</button>'}
          <button data-suggest="What is the difference between a threat and a suspicious file in Wardline?">Threat vs. suspicious, what is the difference?</button>
          <button data-suggest="I think I opened a malicious file. What should I do right now, step by step?">I opened something bad. What now?</button>
          <button data-suggest="How can I tell if a downloaded program is safe before I run it?">How do I check a download before running it?</button>
        </div></div>`;
      return;
    }
    log.innerHTML = msgs.map((m, i) => {
      if (m.role === 'user') return `<div class="msg user">${esc(m.content)}</div>`;
      const streaming = App.chat.streaming && i === msgs.length - 1;
      const body = m.content ? renderMarkdown(m.content) : (streaming ? `<p class="muted">${App.status?.ai?.state === 'ready' ? 'Thinking' : 'Loading the model (a few seconds the first time)'}</p>` : '');
      return `<div class="msg ai ${m.error ? 'err' : ''}"><div class="${streaming ? 'caret' : ''}">${body}</div>
        ${m.error ? `<div class="meta">${esc(m.error)}</div>` : ''}
        ${m.stats ? `<div class="meta">${m.stats}</div>` : ''}</div>`;
    }).join('');
    log.scrollTop = log.scrollHeight;
  },

  setBusy(b) {
    if (!this.el?.isConnected) return;
    const btn = $('#c-send', this.el);
    btn.innerHTML = b ? `${icon('stop')}Stop` : `${icon('send')}Send`;
    btn.classList.toggle('primary', !b);
  },

  async send() {
    const input = $('#c-input', this.el);
    const text = input.value.trim();
    if (!text || App.chat.streaming) return;
    const ai = App.status?.ai;
    if (ai && (!ai.runtime || !ai.models.length)) { toast('Assistant not set up', 'Add a .gguf model to the models folder first.', 'suspicious'); return; }
    input.value = ''; input.style.height = 'auto';
    App.chat.messages.push({ role: 'user', content: text });
    const history = App.chat.messages.map(({ role, content }) => ({ role, content }));
    App.chat.messages.push({ role: 'assistant', content: '' });
    const req = Math.random().toString(36).slice(2);
    App.chat.streaming = req;
    this.setBusy(true);
    this.renderLog();
    const r = await attempt(() => call('ai.chat', { req, messages: history, findings: App.chat.attach.map((f) => f.id) }));
    if (!r) { App.chat.streaming = null; this.setBusy(false); }
  },

  async stop() { await attempt(() => call('ai.stop')); },

  onEvent({ event, data }) {
    if (event === 'ai.state') { if (App.status) App.status.ai = data; this.renderHead(); if (App.chat.streaming) this.renderLog(); return; }
    if (!data || data.req !== App.chat.streaming) return;
    const last = App.chat.messages[App.chat.messages.length - 1];
    if (event === 'ai.token') {
      last.content += data.text;
      this.renderLog();
    } else if (event === 'ai.done') {
      App.chat.streaming = null;
      if (data.error) { last.error = data.error; if (!last.content) last.content = "I couldn't answer that."; }
      else last.stats = `${data.stopped ? 'Stopped · ' : ''}${data.tokens} tokens · ${data.tps} tokens/s`;
      this.setBusy(false);
      this.renderLog();
    }
  },
};
