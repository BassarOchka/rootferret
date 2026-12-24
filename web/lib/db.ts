// One JSON file, no native modules. Good for a single dashboard process and
// up to a few hundred servers; NOT safe with several replicas.
import { randomBytes } from "crypto";
import { chmod, mkdir, readFile, rename, writeFile } from "fs/promises";
import path from "path";
import type { AgentReport, AppSource, AppEvent, CveMatch, Db, Environment, Server, Settings } from "./types";

export const DATA_DIR = process.env.ROOTFERRET_DATA_DIR || path.join(process.cwd(), "data");
const DB_PATH = path.join(DATA_DIR, "db.json");
const MAX_EVENTS = 1000;

export const defaultSettings: Settings = {
  llm: { provider: "", api_key: "", model: "", base_url: "" },
  slack: { enabled: false, webhook_url: "" },
  telegram: { enabled: false, bot_token: "", chat_id: "" },
  webhook: { enabled: false, url: "" },
  email: { enabled: false, host: "", port: 587, secure: false, user: "", password: "", from: "", to: "" },
  alerts: { min_cve_severity: "critical", findings: true, config_changes: true, offline_minutes: 30 },
  cve_sync_hours: 6,
  ldap: {
    enabled: false, url: "", domain: "", user_dn_template: "", base_dn: "",
    allowed_group_dn: "", admin_group_dn: "", skip_tls_verify: false,
  },
};

/** Fill in missing keys, one level deep (which is as deep as Settings goes). */
export function mergeSettings(base: Settings, patch: any): Settings {
  const out: any = structuredClone(base);
  for (const k of Object.keys(base) as (keyof Settings)[]) {
    const v = patch?.[k];
    if (v === undefined) continue;
    out[k] = typeof base[k] === "object" ? { ...(base[k] as object), ...v } : v;
  }
  return out;
}

const str = (v: unknown, max: number) => String(v ?? "").slice(0, max);
function normalizeApps(list: any): AppSource[] {
  return (Array.isArray(list) ? list : []).slice(0, 1000).map((a: any) => ({
    location: str(a.location, 500), ecosystem: str(a.ecosystem, 40), host: a.host ?? null, note: str(a.note, 300),
    packages: (Array.isArray(a.packages) ? a.packages : []).slice(0, 20_000),
  }));
}

/** Accept reports from 0.1 agents too ("rootkit_findings", no paths). */
export function normalizeReport(r: any): AgentReport {
  const findings = (r.findings ?? r.rootkit_findings ?? []).map((f: any) => ({
    check: String(f.check ?? "unknown"),
    category: String(f.category ?? "rootkit"),
    severity: ["info", "warn", "crit"].includes(f.severity) ? f.severity : "info",
    detail: String(f.detail ?? ""),
    paths: Array.isArray(f.paths) ? f.paths.map(String) : [],
    verify: Array.isArray(f.verify) ? f.verify.map(String) : [],
  }));
  return {
    agent_version: String(r.agent_version ?? "?"),
    timestamp: String(r.timestamp ?? new Date().toISOString()),
    host: r.host,
    packages: Array.isArray(r.packages) ? r.packages : [],
    findings,
    metrics: r.metrics ? { ...r.metrics, listeners: r.metrics.listeners ?? [] } : null,
    config_hashes: r.config_hashes ?? {},
    last_scan: r.last_scan ?? null,
    apps: normalizeApps(r.apps),
    apps_at: r.apps_at ?? null,
  };
}

function migrate(d: any): Db {
  const s = d.settings ?? {};
  if (s.llm_provider !== undefined && !s.llm) {
    s.llm = { provider: s.llm_provider, api_key: s.llm_api_key ?? "", model: s.llm_model ?? "", base_url: s.llm_base_url ?? "" };
  }
  return {
    servers: (d.servers ?? []).map((x: any): Server => ({
      ...x,
      environment: x.environment ?? "",
      project: x.project ?? "",
      offline_alerted: x.offline_alerted ?? false,
      scan_requested: x.scan_requested ?? false,
      cve_coverage: x.cve_coverage ?? "pending",
      cve_apps_at: x.cve_apps_at ?? null,
      last_report: x.last_report ? normalizeReport(x.last_report) : null,
      cves: (x.cves ?? []).map((c: any): CveMatch => ({
        ...c, kev: c.kev ?? false, location: c.location ?? "", ack_status: c.ack_status ?? "open", ack_note: c.ack_note ?? "", ack_by: c.ack_by ?? "", ack_at: c.ack_at ?? null,
      })),
    })),
    settings: mergeSettings(defaultSettings, s),
    users: d.users ?? [],
    session_secret: d.session_secret ?? "",
    events: d.events ?? [],
    cve_synced_at: d.cve_synced_at ?? null,
    cve_sync_errors: d.cve_sync_errors ?? [],
  };
}

export async function readDb(): Promise<Db> {
  let raw: string;
  try {
    raw = await readFile(DB_PATH, "utf-8");
  } catch (e: any) {
    if (e.code === "ENOENT") return migrate({});
    throw e;
  }
  // A corrupt file must fail loudly. Treating it as empty would overwrite the
  // data and re-open first-run setup to whoever connects next.
  return migrate(JSON.parse(raw));
}

async function writeDb(db: Db) {
  await mkdir(DATA_DIR, { recursive: true });
  const tmp = `${DB_PATH}.${randomBytes(4).toString("hex")}`;
  await writeFile(tmp, JSON.stringify(db), { mode: 0o600 });
  await rename(tmp, DB_PATH);
  await chmod(DB_PATH, 0o600);
}

// Next.js bundles routes and the scheduler separately, so module-level state
// is duplicated. The lock has to live on globalThis to be shared.
const g = globalThis as unknown as { __rfLock?: Promise<unknown> };

export function update<T>(fn: (db: Db) => T | Promise<T>): Promise<T> {
  const p = (g.__rfLock ?? Promise.resolve()).then(async () => {
    const db = await readDb();
    const out = await fn(db);
    await writeDb(db);
    return out;
  });
  g.__rfLock = p.catch(() => undefined);
  return p;
}

export function newServer(name: string, environment: Environment, project: string): Server {
  return {
    id: randomBytes(8).toString("hex"),
    token: randomBytes(24).toString("hex"),
    name, environment, project,
    created_at: new Date().toISOString(),
    last_report: null, last_seen: null, offline_alerted: false, scan_requested: false,
    cves: [], cve_coverage: "pending", cve_apps_at: null,
  };
}

export function pushEvent(db: Db, server: Server, type: AppEvent["type"], severity: AppEvent["severity"], message: string): AppEvent {
  const e: AppEvent = {
    id: randomBytes(8).toString("hex"),
    server_id: server.id, server_name: server.name,
    type, severity, message, created_at: new Date().toISOString(), acknowledged: false,
  };
  db.events.unshift(e);
  db.events.length = Math.min(db.events.length, MAX_EVENTS);
  return e;
}

/** Everything about a server except its token and raw file hashes. */
export function publicServer(s: Server) {
  const { token: _t, last_report, ...rest } = s;
  if (!last_report) return { ...rest, last_report: null };
  const { config_hashes: _h, ...report } = last_report;
  return { ...rest, last_report: report };
}
