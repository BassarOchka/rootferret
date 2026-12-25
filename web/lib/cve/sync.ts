import { type Alert, cveAlert } from "../alert";
import { DATA_DIR, pushEvent, readDb, update } from "../db";
import { notify } from "../notify";
import { cveKey, CVE_SEVERITIES, isImage, type CveCoverage, type CveMatch, type CveRaw, type Package, type Server } from "../types";
import { fetchArch, matchArch } from "./arch";
import { fetchWindowsFixes, matchWindows } from "./msrc";
import { fetchKev } from "./kev";
import { APP_ECOSYSTEMS, ecosystems, osvLookup, type Target } from "./osv";

const ARCH = ["arch"]; // derivatives such as Manjaro lag behind, so their versions don't line up
const g = globalThis as unknown as { __rfSync?: Promise<void> };
export const syncRunning = () => !!g.__rfSync;

/** Starts a sync unless one is already running; returns the running one. */
export function syncCves(onlyServer?: string): Promise<void> {
  return (g.__rfSync ??= run(onlyServer).finally(() => { g.__rfSync = undefined; }));
}

async function run(only?: string) {
  const servers = (await readDb()).servers.filter((s) => s.last_report && (!only || s.id === only));
  const errors: string[] = [];
  const { kev, error: kevError } = await fetchKev(DATA_DIR);
  if (kevError) errors.push(kevError);

  // One target per place that has packages: the server itself, each
  // application, each container. "" is the server.
  type Outcome = { cov: CveCoverage; raw: CveRaw[] };
  const result = new Map<string, Map<string, Outcome>>();
  const set = (id: string, location: string, o: Outcome) => {
    const m = result.get(id) ?? result.set(id, new Map()).get(id)!;
    const prev = m.get(location); // one place can have several ecosystems
    m.set(location, prev ? { cov: prev.cov === "error" ? "error" : o.cov, raw: [...prev.raw, ...o.raw] } : o);
  };
  const osv: (Target & { server: string })[] = [];
  const arch: { server: string; location: string; packages: Package[] }[] = [];
  const win: Server[] = [];
  for (const s of servers) {
    const r = s.last_report!;
    const places = [{ location: "", ecosystem: "os", host: r.host, packages: r.packages }, ...r.apps];
    places.forEach((p, i) => {
      const base = { id: `${s.id}/${i}`, server: s.id, location: p.location, packages: p.packages, goos: r.host.os_id === "windows" ? "windows" : "linux" };
      if (p.ecosystem !== "os") {
        if (APP_ECOSYSTEMS.includes(p.ecosystem)) osv.push({ ...base, eco: p.ecosystem });
      } else if (!p.host || !p.packages.length) set(s.id, p.location, { cov: "unsupported", raw: [] });
      else if (ecosystems(p.host)) osv.push({ ...base, host: p.host });
      else if (ARCH.includes(p.host.os_id)) arch.push(base);
      else if (p.host.os_id !== "windows") set(s.id, p.location, { cov: "unsupported", raw: [] });
    });
    if (r.host.os_id === "windows") win.push(s);
  }

  if (osv.length) {
    const r = await osvLookup(osv, DATA_DIR);
    errors.push(...r.errors);
    for (const t of osv) set(t.server, t.location, r.failedTargets.has(t.id) ? { cov: "error", raw: [] } : { cov: "covered", raw: r.matches.get(t.id) ?? [] });
  }
  if (arch.length) {
    try {
      const groups = await fetchArch();
      for (const t of arch) set(t.server, t.location, { cov: "covered", raw: matchArch(groups, t.packages).map((c) => ({ ...c, location: t.location })) });
    } catch (e: any) {
      errors.push(e.message);
      for (const t of arch) set(t.server, t.location, { cov: "error", raw: [] });
    }
  }
  if (win.length) {
    const r = await fetchWindowsFixes(DATA_DIR);
    errors.push(...r.errors);
    for (const s of win) result.get(s.id)?.delete("");
    for (const s of win) set(s.id, "", r.fixes.length ? { cov: "covered", raw: matchWindows(r.fixes, s.last_report!.host) } : { cov: "error", raw: [] });
  }

  const { alerts, settings } = await update((db) => {
    const min = CVE_SEVERITIES.indexOf(db.settings.alerts.min_cve_severity);
    const alerts: { server: Server; alert: Alert }[] = [];
    for (const used of servers) {
      const places = result.get(used.id);
      const s = db.server(used.id); // may have been removed meanwhile
      if (!s || !places) continue;
      s.cve_coverage = places.get("")?.cov ?? "unsupported";
      s.cve_apps_at = used.last_report!.apps_at;
      const prior = new Map(s.cves.map((c) => [cveKey(c), c]));
      // where the lookup failed, keep the last known CVEs of that place
      const kept = s.cves.filter((c) => places.get(c.location)?.cov === "error");
      const raw = new Map<string, CveRaw>([...kept, ...[...places.values()].flatMap((p) => p.raw)].map((c) => [cveKey(c), c]));
      // Stored images can bring tens of thousands of entries: keep what matters.
      const worth = (c: CveRaw) => !isImage(c.location) || c.severity === "critical" || c.severity === "high" || kev.has(c.cve_id);
      s.cves = [...raw.values()].filter(worth).map((c): CveMatch => {
        const p = prior.get(cveKey(c));
        return { ...c, kev: kev.has(c.cve_id), ack_status: p?.ack_status ?? "open", ack_note: p?.ack_note ?? "", ack_by: p?.ack_by ?? "", ack_at: p?.ack_at ?? null };
      });
      // New at or above the threshold, or (whatever the severity) newly exploited in the wild.
      // Containers get new names when recreated: the same flaw in the same
      // package elsewhere on this server is not news.
      const seen = new Map<string, CveMatch>();
      for (const c of prior.values()) { const k = `${c.cve_id}|${c.package}`; if (!seen.get(k)?.kev) seen.set(k, c); }
      const fresh = s.cves.filter((c) => {
        if (isImage(c.location)) return false; // nothing runs from it
        const p = seen.get(`${c.cve_id}|${c.package}`);
        if (c.kev && !p?.kev) return c.ack_status !== "ignored";
        return !p && CVE_SEVERITIES.indexOf(c.severity) <= min;
      }).sort((a, b) => Number(b.kev) - Number(a.kev));
      if (fresh.length) {
        const alert = cveAlert(fresh);
        pushEvent(db, s, "cve", alert.severity, alert.event);
        alerts.push({ server: s, alert });
      }
    }
    if (!only) db.cve_synced_at = new Date().toISOString();
    db.cve_sync_errors = errors.slice(0, 20);
    return { alerts, settings: db.settings };
  });
  for (const a of alerts) await notify(settings, a.server, a.alert);
}
