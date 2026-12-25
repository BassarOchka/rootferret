import { readDb, update } from "@/lib/db";
import { readJson } from "@/lib/input";
import { forAgent, policyOf } from "@/lib/policy";
import { normalizeScan } from "@/lib/report";
import { setScan } from "@/lib/scan";

/** Between reports agents say here whether they are scanning, and pick up requests. */
export async function POST(req: Request) {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
  const db = await readDb();
  const s = token && db.serverByToken(token);
  if (!s) return Response.json({ error: "unknown token" }, { status: 403 });
  const body = await readJson(req, 20_000);
  setScan(s.id, normalizeScan(body?.scan));
  const scan_now = s.scan_requested;
  if (scan_now) await update((d) => { const x = d.server(s.id); if (x) x.scan_requested = false; });
  return Response.json({ ok: true, scan_now, policy: forAgent(policyOf(db.policies, s)) });
}
