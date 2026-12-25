// Turns whatever an agent sent into a valid report. Agents run on machines
// that may be compromised, so nothing about the shape or size is trusted.
import type { ScanProgress, AgentReport, AppSource, Finding, HostFacts, Metrics, Package } from "./types";

const str = (v: unknown, max: number) => (typeof v === "string" || typeof v === "number" ? String(v).slice(0, max) : "");
const num = (v: unknown) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const arr = (v: unknown, max: number): any[] => (Array.isArray(v) ? v.slice(0, max).filter((x) => x !== null && x !== undefined) : []);
const date = (v: unknown) => (typeof v === "string" && !Number.isNaN(Date.parse(v)) ? v.slice(0, 40) : null);

const host = (h: any): HostFacts => ({
  hostname: str(h?.hostname, 255), os_id: str(h?.os_id, 60), os_version: str(h?.os_version, 60), pretty_name: str(h?.pretty_name, 200),
  kernel: str(h?.kernel, 200), arch: str(h?.arch, 30), uptime_seconds: num(h?.uptime_seconds), pkg_manager: str(h?.pkg_manager, 20),
});

const packages = (v: unknown, max: number): Package[] => arr(v, max).flatMap((p) => {
  const name = str(p.name, 300);
  if (!name) return [];
  const source = str(p.source, 300);
  const source_version = str(p.source_version, 150);
  return [{ name, version: str(p.version, 150), ...(source ? { source } : {}), ...(source_version ? { source_version } : {}) }];
});

const finding = (f: any): Finding => ({
  check: str(f.check, 100) || "unknown",
  category: str(f.category, 40) || "rootkit",
  severity: ["info", "warn", "crit"].includes(f.severity) ? f.severity : "info",
  detail: str(f.detail, 4000),
  paths: arr(f.paths, 100).map((x) => str(x, 4096)),
  verify: arr(f.verify, 30).map((x) => str(x, 8192)),
});

const metrics = (m: any): Metrics | null => (m && typeof m === "object" ? {
  load1: num(m.load1), mem_used_pct: num(m.mem_used_pct), disk_used_pct: num(m.disk_used_pct), reboot_required: m.reboot_required === true,
  listeners: arr(m.listeners, 1000).map((l) => ({ addr: str(l.addr, 60), port: num(l.port), process: str(l.process, 100) })),
} : null);

const app = (a: any): AppSource => ({
  location: str(a.location, 500), ecosystem: str(a.ecosystem, 40), host: a.host ? host(a.host) : null, note: str(a.note, 300), packages: packages(a.packages, 20_000),
});

export const normalizeScan = (s: any): ScanProgress | null => (s && typeof s === "object" ? {
  started: date(s.started) ?? new Date().toISOString(),
  steps: arr(s.steps, 20).map((x) => ({ module: str(x.module, 40), state: ["wait", "run", "done"].includes(x.state) ? x.state : "wait", detail: str(x.detail, 60) })),
} : null);

export function normalizeReport(r: any): AgentReport {
  const hashes = r?.config_hashes && typeof r.config_hashes === "object" ? Object.entries(r.config_hashes) : [];
  return {
    agent_version: str(r?.agent_version, 40) || "?",
    timestamp: date(r?.timestamp) ?? new Date().toISOString(),
    host: host(r?.host),
    packages: packages(r?.packages, 50_000),
    findings: arr(r?.findings ?? r?.rootkit_findings, 200).map(finding), // 0.1 agents used the second name
    metrics: metrics(r?.metrics),
    config_hashes: Object.fromEntries(hashes.slice(0, 1000).map(([k, v]) => [k.slice(0, 4096), str(v, 64)])),
    last_scan: date(r?.last_scan),
    apps: arr(r?.apps, 1000).map(app),
    apps_at: date(r?.apps_at),
    modules: arr(r?.modules, 30).map((m) => ({ module: str(m.module, 40), mode: str(m.mode, 10), active: m.active === true, reason: str(m.reason, 200) })),
    policy_local: r?.policy_local === true,
  };
}
