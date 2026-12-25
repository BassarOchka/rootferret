import { guarded } from "@/lib/auth";
import { readDb, update } from "@/lib/db";
import { bad } from "@/lib/input";
import { scanState } from "@/lib/scan";

export const GET = guarded("viewer", async (_req, { params }) => {
  const s = (await readDb()).server((await params).id);
  return s ? Response.json(scanState(s)) : bad("not found", 404);
});

/** The agent picks this up within half a minute; before 0.6.1, with its next report. */
export const POST = guarded("admin", async (_req, { params }) => {
  const { id } = await params;
  const ok = await update((db) => {
    const s = db.server(id);
    if (s) s.scan_requested = true;
    return !!s;
  });
  return ok ? Response.json({ ok }) : bad("not found", 404);
});
