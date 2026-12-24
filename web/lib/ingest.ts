import { normalizeReport, pushEvent, update } from "./db";
import { notify } from "./notify";
import type { Server } from "./types";

const SCAN_CHECKS = ["antivirus", "webshells"]; // checks.Malware in the agent

/** Stores an agent report and turns what CHANGED into events and alerts. */
export async function ingest(token: string, body: any): Promise<{ scan_now: boolean; first: boolean; apps: boolean; id: string } | null> {
  const r = await update((db) => {
    const s = db.servers.find((x) => x.token === token);
    if (!s) return null;
    const next = normalizeReport(body);
    const prev = s.last_report;
    // A restarted agent has no scan results until its next daily scan. Keep the
    // previous ones, or they would vanish and then alert again.
    if (prev?.last_scan && !next.last_scan) {
      next.last_scan = prev.last_scan;
      next.findings.push(...prev.findings.filter((f) => SCAN_CHECKS.includes(f.check) && !next.findings.some((x) => x.check === f.check)));
    }
    // Applications and containers arrive only after a scan.
    if (prev && !next.apps_at) {
      next.apps = prev.apps;
      next.apps_at = prev.apps_at;
    }
    const alerts: { sev: "warn" | "crit"; text: string }[] = [];

    // An upgrade from an old agent has no baseline, so don't report every file as new.
    if (prev && Object.keys(prev.config_hashes).length) {
      const [a, b] = [prev.config_hashes, next.config_hashes];
      const diff = [
        ...Object.keys(b).filter((p) => a[p] && a[p] !== b[p]).map((p) => `changed ${p}`),
        ...Object.keys(b).filter((p) => !a[p]).map((p) => `added ${p}`),
        ...Object.keys(a).filter((p) => !b[p]).map((p) => `removed ${p}`),
      ];
      if (diff.length) {
        const text = `config files: ${diff.slice(0, 20).join(", ")}${diff.length > 20 ? ` and ${diff.length - 20} more` : ""}`;
        pushEvent(db, s, "config_change", "warn", text);
        if (db.settings.alerts.config_changes) alerts.push({ sev: "warn", text });
      }
    }
    // Alert when a check becomes critical, or a critical one gains a new path.
    for (const f of next.findings) {
      if (f.severity !== "crit") continue;
      const strip = (p: string) => p.replace(/ \(pid \d+\)$/, "");
      const old = prev?.findings.find((x) => x.check === f.check && x.severity === "crit");
      const known = new Set(old?.paths.map(strip));
      const fresh = f.paths.filter((p) => !known.has(strip(p)));
      if (old && !fresh.length) continue;
      const text = `${f.check}: ${f.detail}${fresh.length ? ` [${fresh.slice(0, 10).join(", ")}]` : ""}`;
      pushEvent(db, s, "finding", "crit", text);
      if (db.settings.alerts.findings) alerts.push({ sev: "crit", text });
    }

    const scan_now = s.scan_requested;
    s.scan_requested = false;
    s.last_report = next;
    s.last_seen = new Date().toISOString();
    s.offline_alerted = false;
    s.name ||= next.host.hostname;
    return { scan_now, first: !prev, apps: !!body.apps_at, id: s.id, alerts, settings: db.settings, server: s as Server };
  });
  if (!r) return null;
  void Promise.all(r.alerts.map((a) => notify(r.settings, r.server, a.sev, a.text)));
  return { scan_now: r.scan_now, first: r.first, apps: r.apps, id: r.id };
}
