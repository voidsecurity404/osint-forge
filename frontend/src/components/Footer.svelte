<script lang="ts">
  import { app } from "../lib/state.svelte";
  import { stageName } from "../lib/i18n";

  let showLogs = $state(true);
  let logEl = $state<HTMLDivElement | null>(null);
  // Follow the newest line like a terminal — unless the user scrolled up to
  // read something, then leave the position alone until they scroll back down.
  let follow = true;

  function onScroll() {
    if (!logEl) return;
    follow = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 24;
  }

  $effect(() => {
    app.logs; // re-run on every new line
    const el = logEl;
    if (!el) return;
    if (app.logs.length <= 1) follow = true; // a new scan starts at the bottom again
    if (follow) requestAnimationFrame(() => (el.scrollTop = el.scrollHeight));
  });

  const ABORTED: Record<string, string> = {
    cancelled: "Остановлено — результат неполный",
    timeout: "Прервано по лимиту времени — результат неполный",
  };
</script>

<footer>
  <div class="status">
    <span class="dot" class:on={app.running}></span>
    {#if app.progress?.finished && app.progress.aborted}
      <strong class="warn">{ABORTED[app.progress.aborted] ?? "Сканирование прервано"}</strong>
    {:else if app.progress}
      <strong>{stageName(app.progress.phase)}</strong>
      {#if app.progress.running}· {app.progress.running}{/if}
      · {app.progress.done}/{app.progress.total}
    {:else if app.running}
      <strong>Сканирование…</strong>
    {:else}
      Готово
    {/if}
    <span class="sep">|</span>
    <span>узлов: {app.liveCounts.nodes} · связей: {app.liveCounts.edges}</span>
    {#if app.layoutBusy}
      <span class="sep">|</span><span class="layout-busy" title="Узлы раскладываются так, чтобы не перекрываться (в фоне, интерфейс не блокируется)">🧭 Раскладка графа…</span>
    {/if}
    {#if !app.nmapOk}
      <span class="sep">|</span><span class="warn">nmap не установлен — резервный сканер</span>
    {/if}
    <span class="grow"></span>
    <button class="ghost sm" onclick={() => (showLogs = !showLogs)}>
      {showLogs ? "Скрыть журнал" : "Журнал"}
    </button>
  </div>
  {#if showLogs}
    <div class="logs" bind:this={logEl} onscroll={onScroll}>
      {#each app.logs as l}
        <div class="log {l.level}"><span class="src">{l.source}</span> {l.message}</div>
      {/each}
      {#if app.logs.length === 0}<div class="muted">Здесь появится журнал…</div>{/if}
    </div>
  {/if}
</footer>
