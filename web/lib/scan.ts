import type { ScanProgress, Server } from "./types";

// What the agents said they are doing. Kept in memory only: it is out of date
// within seconds, and every agent repeats it.
const g = globalThis as unknown as { __rfScans?: Map<string, { at: number; scan: ScanProgress | null }> };
const scans = (g.__rfScans ??= new Map());
const FRESH = 90_000; // an agent that was stopped during a scan falls silent

export const setScan = (id: string, scan: ScanProgress | null) => { scans.set(id, { at: Date.now(), scan }); };

export interface ScanState {
  requested: boolean;
  scan: ScanProgress | null;
  live: boolean; // the agent is in touch and can show its progress
  last_seen: string | null; // changes with every report
}

export function scanState(s: Pick<Server, "id" | "scan_requested" | "last_seen">): ScanState {
  const x = scans.get(s.id);
  const live = !!x && Date.now() - x.at < FRESH;
  return { requested: s.scan_requested, scan: live ? x!.scan : null, live, last_seen: s.last_seen };
}
