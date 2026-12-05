<script lang="ts">
  import { app, errMsg } from "../lib/state.svelte";
  import {
    EventsOn, ParseScope, ProjectDelete, ProjectList, ProjectSave, ProjectScan, QueueGet,
    type Project, type QueueStatus, type ScopeImport,
  } from "../lib/api";
  import { onMount } from "svelte";

  let projects = $state<Project[]>([]);
  let queue = $state<QueueStatus | null>(null);

  // editor
  let editing = $state<Partial<Project> | null>(null);
  let scopeText = $state("");
  let preview = $state<ScopeImport | null>(null);
  let consent = $state(false);

  async function load() {
    try {
      [projects, queue] = await Promise.all([ProjectList(), QueueGet()]);
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  function startNew() {
    editing = { name: "", targets: [], scope: [], consent: false };
    scopeText = "";
    preview = null;
  }

  function edit(p: Project) {
    editing = { ...p };
    // Show the project back as editable text: targets, extra scope, exclusions.
    const extra = p.scope.filter((s) => !s.startsWith("!") && !p.targets.includes(s));
    const ex = p.scope.filter((s) => s.startsWith("!"));
    scopeText = [...p.targets, ...extra, ...(ex.length ? ["", "out of scope:", ...ex.map((s) => s.slice(1))] : [])].join("\n");
    preview = null;
  }

  // Parse on the server so the UI and the scanner agree on every entry.
  let parseTimer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const text = scopeText;
    clearTimeout(parseTimer);
    if (!editing) return;
    parseTimer = setTimeout(async () => {
      try {
        preview = text.trim() ? await ParseScope(text) : null;
      } catch {
        preview = null;
      }
    }, 250);
  });

  async function loadFile(e: Event) {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (f) scopeText = await f.text();
  }

  async function save() {
    if (!editing) return;
    if (!preview?.targets?.length) {
      app.flash("В scope нет ни одной цели для сканирования");
      return;
    }
    try {
      await ProjectSave({ ...editing, targets: preview.targets ?? [], scope: preview.scope ?? [] });
      app.flash("✅ Проект сохранён: " + editing.name);
      editing = null;
      load();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  async function run(p: Project) {
    if (!consent && !confirm("Активное сканирование выключено — будут работать только пассивные источники. Продолжить?")) return;
    try {
      const r = await ProjectScan(p.id, consent);
      app.flash("▶ " + p.name + ": " + r.message);
      load();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  async function remove(p: Project) {
    if (!confirm(`Удалить проект «${p.name}»? История сканирований целей останется.`)) return;
    try {
      await ProjectDelete(p.id);
      load();
    } catch (e) {
      app.flash("❌ " + errMsg(e));
    }
  }

  onMount(() => {
    load();
    const off = EventsOn("scan:queue", (q: QueueStatus) => (queue = q));
    return off;
  });
</script>

<aside class="drawer">
  <div class="drawer-head">
    <h2>📁 Проекты</h2>
    <button class="ghost sm" onclick={() => (app.drawer = null)} aria-label="Закрыть">✕</button>
  </div>
  <p class="muted sm">
    Проект — набор целей с общей областью (scope) и исключениями. Все цели сканируются по очереди;
    хосты из «out of scope» никогда не зондируются активно.
  </p>

  {#if queue && (queue.running || queue.pending.length)}
    <div class="mon-change">
      ⏳ {queue.running ? `Сейчас: ${queue.target}${queue.project ? ` (${queue.project})` : ""}` : "Ожидание"}
      {#if queue.pending.length} · в очереди: {queue.pending.join(", ")}{/if}
    </div>
  {/if}

  {#if editing}
    <div class="mon-add">
      <input type="text" placeholder="Название (например, Acme bug bounty)" bind:value={editing.name} />
      <label class="sm">Scope — по строке: домен, *.wildcard, URL, IP, CIDR. «!хост» или раздел «out of scope:» — исключения.
        Можно вставить экспорт scope HackerOne (CSV).
        <textarea rows="9" bind:value={scopeText} placeholder={"*.acme.com\napi.acme.io\n10.20.0.0/16\n\nout of scope:\nstatus.acme.com"}></textarea>
      </label>
      <label class="row sm">📄 <input type="file" accept=".csv,.txt" onchange={loadFile} /></label>
      {#if preview}
        <div class="meta">
          🎯 Цели ({preview.targets?.length ?? 0}): {(preview.targets ?? []).join(", ") || "—"}<br />
          ✅ В scope: {(preview.scope ?? []).filter((s) => !s.startsWith("!")).join(", ") || "—"}<br />
          ⛔ Исключено: {(preview.scope ?? []).filter((s) => s.startsWith("!")).map((s) => s.slice(1)).join(", ") || "—"}
          {#if preview.skipped?.length}<br />⏭ Пропущено (не сетевые активы): {preview.skipped.join(", ")}{/if}
        </div>
      {/if}
      <div class="mon-actions">
        <button class="primary sm" onclick={save}>💾 Сохранить</button>
        <button class="ghost sm" onclick={() => (editing = null)}>Отмена</button>
      </div>
    </div>
  {:else}
    <div class="mon-actions">
      <button class="primary sm" onclick={startNew}>＋ Новый проект</button>
      <label class="row sm"><input type="checkbox" bind:checked={consent} /> Активное сканирование (есть письменное разрешение)</label>
    </div>
  {/if}

  {#if projects.length === 0 && !editing}
    <p class="muted center sm">Проектов пока нет.</p>
  {/if}
  <ul class="mon-list">
    {#each projects as p (p.id)}
      <li>
        <div class="mon-line">
          <span class="name">{p.name}</span>
          <span>
            <button class="ghost sm" onclick={() => run(p)} title="Сканировать все цели по очереди">▶</button>
            <button class="ghost sm" onclick={() => edit(p)} title="Изменить">✏️</button>
            <button class="ghost sm danger-text" onclick={() => remove(p)} title="Удалить">🗑</button>
          </span>
        </div>
        <div class="meta">🎯 {p.targets.join(", ")}</div>
        {#if p.scope.some((s) => s.startsWith("!"))}
          <div class="meta">⛔ {p.scope.filter((s) => s.startsWith("!")).map((s) => s.slice(1)).join(", ")}</div>
        {/if}
      </li>
    {/each}
  </ul>
</aside>

<style>
  textarea {
    display: block;
    width: 100%;
    margin-top: 4px;
    padding: 7px 10px;
    box-sizing: border-box;
    resize: vertical;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: ui-monospace, monospace;
    font-size: 12px;
  }
  textarea:focus { outline: none; border-color: var(--accent); }
  input[type="file"] { font-size: 11px; color: var(--muted); }
</style>
