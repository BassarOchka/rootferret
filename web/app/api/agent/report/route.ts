import { syncCves } from "@/lib/cve/sync";
import { readDb } from "@/lib/db";
import { ingest } from "@/lib/ingest";
import { readJson } from "@/lib/input";

const MAX = 32 * 1024 * 1024;

/** Authenticated by the per-server token, not by a browser session. */
export async function POST(req: Request) {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
  if (!token) return Response.json({ error: "missing token" }, { status: 401 });
  // before reading the body: strangers must not be able to fill the memory
  if (!(await readDb()).serverByToken(token)) return Response.json({ error: "unknown token" }, { status: 403 });
  const body = await readJson(req, MAX);
  if (typeof body?.host?.hostname !== "string" || !Array.isArray(body.packages)) {
    return Response.json({ error: `malformed report, or larger than ${MAX >> 20} MB` }, { status: 400 });
  }
  const r = await ingest(token, body);
  if (!r) return Response.json({ error: "unknown token" }, { status: 403 });
  if (r.first || r.apps) syncCves(r.id).catch((e) => console.error("cve sync:", e)); // don't make new data wait for the schedule
  return Response.json({ ok: true, scan_now: r.scan_now, policy: r.policy });
}
