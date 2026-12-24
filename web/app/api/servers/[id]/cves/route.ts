import { guarded } from "@/lib/auth";
import { update } from "@/lib/db";
import { bad, str } from "@/lib/input";
import { cveKey } from "@/lib/types";

/** Acknowledge, ignore or reopen: {items: ["CVE-1|openssl|"]  (see cveKey), status, note} */
export const POST = guarded("admin", async (req, { params }, session) => {
  const { id } = await params;
  const b = await req.json().catch(() => ({}));
  if (!["open", "acknowledged", "ignored"].includes(b.status) || !Array.isArray(b.items)) return bad("expected items and status");
  const keys = new Set(b.items.map(String));
  const n = await update((db) => {
    const s = db.servers.find((x) => x.id === id);
    if (!s) return -1;
    let n = 0;
    for (const c of s.cves) {
      if (!keys.has(cveKey(c))) continue;
      const open = b.status === "open";
      Object.assign(c, { ack_status: b.status, ack_note: open ? "" : str(b.note, 2000), ack_by: open ? "" : session.username, ack_at: open ? null : new Date().toISOString() });
      n++;
    }
    return n;
  });
  return n < 0 ? bad("not found", 404) : Response.json({ updated: n });
});
