<script lang="ts">
  import Icon from "./Icon.svelte";
  import { tr } from "../lib/lang";
  import { app } from "../lib/state.svelte";
  import { stageName } from "../lib/i18n";
  import { runningLabel } from "../lib/progress";

  // Closed by default: a wall of log lines is not the first thing a user needs.
  // Errors still show, as a count on the button.
  let showLogs = $state(false);
  const errors = $derived(app.logs.filter((l) => l.level === "error").length);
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
    cancelled: tr("Остановлено — результат неполный"),
    timeout: tr("Прервано по лимиту времени — результат неполный"),
  };
</script>

<footer>
  <div class="status">
    <span class="dot" class:on={app.running}></span>
    {#if app.progress?.finished && app.progress.aborted}
      <strong class="warn">{ABORTED[app.progress.aborted] ?? tr("Сканирование прервано")}</strong>
    {:else if app.progress}
      <strong>{stageName(app.progress.phase)}</strong>
      {#if app.progress.running}· {runningLabel(app.progress)}{/if}
      · {app.progress.done}/{app.progress.total}
    {:else if app.running}
      <strong>{tr("Сканирование…")}</strong>
    {:else}
      {tr("Готово")}
    {/if}
    <span class="sep" aria-hidden="true">|</span>
    <span>{tr("узлов:")} {app.liveCounts.nodes} {tr("· связей:")} {app.liveCounts.edges}</span>
    {#if !app.nmapOk}
      <span class="sep" aria-hidden="true">|</span><span class="warn">{tr("nmap не установлен — резервный сканер")}</span>
    {/if}
    <span class="grow"></span>
    <button class="ghost sm" aria-expanded={showLogs} onclick={() => (showLogs = !showLogs)}>
      <Icon name="file" size={14} /> {showLogs ? tr("Скрыть журнал") : tr("Журнал")}
      {#if errors}<span class="pill bad" title={tr("Ошибок в журнале: {0}", errors)}>{errors}</span>{/if}
    </button>
  </div>
  {#if showLogs}
    <div class="logs" bind:this={logEl} onscroll={onScroll}>
      {#each app.logs as l}
        <div class="log {l.level}"><span class="src">{l.source}</span> {l.message}</div>
      {/each}
      {#if app.logs.length === 0}<div class="muted">{tr("Здесь появится журнал…")}</div>{/if}
    </div>
  {/if}
</footer>
