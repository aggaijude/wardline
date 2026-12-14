'use strict';

(async function boot() {
  window.wardline.onEvent((m) => App.onCoreEvent(m));
  App.on((m) => Pages.assistant.onEvent(m));
  App.on((m) => Pages.settings.onEvent(m));

  $('#nav').addEventListener('click', (e) => {
    const b = e.target.closest('[data-page]');
    if (b) App.go(b.dataset.page);
  });
  $('#res').addEventListener('click', () => App.go('settings'));
  // Dropping a file anywhere else should not navigate the window.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());

  // Wait for the engine (first start compiles rules and loads the ML model).
  $('#main').innerHTML = `<div class="page"><div class="card" style="max-width:420px;margin:12vh auto;text-align:center">
    <div class="hero-icon" style="margin:0 auto 12px;background:var(--accent-soft);color:var(--accent)">${icon('shield')}</div>
    <div class="hero-title" style="font-size:22px">Starting Wardline…</div><p class="muted">Loading detection rules.</p></div></div>`;
  for (let i = 0; i < 200; i++) {
    try { App.settings = await call('settings.get'); break; } catch { await new Promise((r) => setTimeout(r, 150)); }
  }
  await App.applyTheme(App.settings?.theme || 'system');
  await App.poll();
  App.go('home');

  let timer = null;
  const schedule = () => {
    clearInterval(timer);
    timer = setInterval(() => App.poll(), document.hidden ? 10000 : 2000);
  };
  document.addEventListener('visibilitychange', schedule);
  schedule();
})();
