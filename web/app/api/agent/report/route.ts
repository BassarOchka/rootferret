import { syncCves } from "@/lib/cve/sync";
import { ingest } from "@/lib/ingest";

const MAX = 20 * 1024 * 1024;

/** Authenticated by the per-server token, not by a browser session. */
export async function POST(req: Request) {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
  if (!token) return Response.json({ error: "missing token" }, { status: 401 });
  if (Number(req.headers.get("content-length") ?? 0) > MAX) return Response.json({ error: "report too large" }, { status: 413 });
  const body = await req.json().catch(() => null);
  if (typeof body?.host?.hostname !== "string" || !Array.isArray(body.packages)) {
    return Response.json({ error: "malformed report" }, { status: 400 });
  }
  const r = await ingest(token, body);
  if (!r) return Response.json({ error: "unknown token" }, { status: 403 });
  if (r.first || r.apps) syncCves(r.id).catch((e) => console.error("cve sync:", e)); // don't make new data wait for the schedule
  return Response.json({ ok: true, scan_now: r.scan_now });
}
