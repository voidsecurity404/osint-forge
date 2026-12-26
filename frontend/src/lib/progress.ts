// Pure helpers of the scan progress bar.
import type { core } from "./models";

/** Pipeline stages in the order they run (internal/core/pipeline.go). */
export const STAGE_ORDER = ["Discovery", "Resolve", "Probe", "Web", "Enrich", "Post"];

export interface StageStep { stage: string; state: "done" | "now" | "todo" }

type P = Pick<core.Progress, "phase" | "done" | "total" | "finished" | "aborted">;

/** 0–100. 100 only when the scan really ran to the end. */
export function percent(p: P | null | undefined): number {
  if (!p) return 0;
  if (p.finished && !p.aborted) return 100;
  if (!(p.total > 0)) return 0;
  return Math.max(0, Math.min(99, Math.round((p.done / p.total) * 100)));
}

type R = Pick<core.Progress, "running" | "subDone" | "subTotal">;

/** The running source, with its own progress appended ("fuzz 1240/4751") when
 * the source reports a sub-total, so a long source does not look frozen. */
export function runningLabel(p: R | null | undefined): string {
  if (!p || !p.running) return "";
  if (p.subTotal > 0) return `${p.running} ${p.subDone}/${p.subTotal}`;
  return p.running;
}

export function stageSteps(p: P | null | undefined): StageStep[] {
  const at = p ? STAGE_ORDER.indexOf(p.phase) : -1;
  const all = !!p?.finished && !p.aborted;
  return STAGE_ORDER.map((stage, i) => ({ stage, state: all || i < at ? "done" : i === at ? "now" : "todo" }));
}
