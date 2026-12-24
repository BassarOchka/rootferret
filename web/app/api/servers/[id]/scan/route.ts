import { guarded } from "@/lib/auth";
import { update } from "@/lib/db";
import { bad } from "@/lib/input";

/** The agent picks this up with its next report. */
export const POST = guarded("admin", async (_req, { params }) => {
  const { id } = await params;
  const ok = await update((db) => {
    const s = db.servers.find((x) => x.id === id);
    if (s) s.scan_requested = true;
    return !!s;
  });
  return ok ? Response.json({ ok }) : bad("not found", 404);
});
