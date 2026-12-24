import { guarded } from "@/lib/auth";
import { syncCves, syncRunning } from "@/lib/cve/sync";
import { readDb, update } from "@/lib/db";

export const GET = guarded("viewer", async () => {
  const db = await readDb();
  return Response.json({ running: syncRunning(), last: db.cve_synced_at, errors: db.cve_sync_errors });
});

/** Runs in the background: the first sync of a big fleet takes minutes. */
export const POST = guarded("admin", async () => {
  syncCves().catch((e) => update((db) => { db.cve_sync_errors = [String(e.message)]; }));
  return Response.json({ running: true }, { status: 202 });
});
