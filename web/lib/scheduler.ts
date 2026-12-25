import { plainAlert } from "./alert";
import { syncCves, syncRunning } from "./cve/sync";
import { pushEvent, readDb, update } from "./db";
import { notify } from "./notify";

/** Runs inside the web process: no cron job or systemd timer to set up. */
export async function tick(now = Date.now()) {
  const db = await readDb();
  const min = db.settings.alerts.offline_minutes;
  const down = db.servers.filter((s) => min > 0 && s.last_seen && !s.offline_alerted && now - Date.parse(s.last_seen) > min * 60_000);
  for (const s of down) {
    const text = `no reports for more than ${min} minutes: the server or its agent is down`;
    await update((d) => {
      const x = d.server(s.id);
      if (x) { x.offline_alerted = true; pushEvent(d, x, "offline", "crit", text); }
    });
    await notify(db.settings, s, plainAlert("crit", "server is silent", text));
  }
  const h = db.settings.cve_sync_hours;
  const due = h > 0 && (!db.cve_synced_at || now - Date.parse(db.cve_synced_at) > h * 3600_000);
  if (due && !syncRunning() && db.servers.some((s) => s.last_report)) return syncCves();
  // servers that enrolled, or sent a new list of applications, since the last sync
  const fresh = db.servers.find((s) => s.last_report && (s.cve_coverage === "pending" || s.cve_apps_at !== s.last_report.apps_at));
  if (fresh && !syncRunning()) await syncCves(fresh.id);
}

export function startScheduler() {
  const g = globalThis as unknown as { __rfTimer?: NodeJS.Timeout };
  g.__rfTimer ??= setInterval(() => tick().catch((e) => console.error("scheduler:", e)), 60_000);
}
