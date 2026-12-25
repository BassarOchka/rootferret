import { guarded } from "@/lib/auth";
import { readDb, update } from "@/lib/db";

export const GET = guarded("viewer", async () => Response.json((await readDb()).events));

/** {ids: [...]} or {all: true} */
export const POST = guarded("admin", async (req) => {
  const b = await req.json().catch(() => ({}));
  const ids = Array.isArray(b.ids) ? b.ids.slice(0, 1000).map(String) : [];
  await update((db) => db.acknowledgeEvents(b.all ? "all" : ids));
  return Response.json({ ok: true });
});
