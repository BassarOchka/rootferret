import { guarded } from "@/lib/auth";
import { readDb, update } from "@/lib/db";

export const GET = guarded("viewer", async () => Response.json((await readDb()).events));

/** {ids: [...]} or {all: true} */
export const POST = guarded("admin", async (req) => {
  const b = await req.json().catch(() => ({}));
  await update((db) => {
    for (const e of db.events) if (b.all || (b.ids ?? []).includes(e.id)) e.acknowledged = true;
  });
  return Response.json({ ok: true });
});
