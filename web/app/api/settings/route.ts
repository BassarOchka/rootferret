import { guarded } from "@/lib/auth";
import { readDb, update } from "@/lib/db";
import { bad } from "@/lib/input";
import { applySettings, maskSettings } from "@/lib/settings";

export const GET = guarded("admin", async () => Response.json(maskSettings((await readDb()).settings)));

export const POST = guarded("admin", async (req) => {
  const b = await req.json().catch(() => null);
  if (!b || typeof b !== "object") return bad("invalid JSON");
  const r = await update((db) => {
    const next = applySettings(db.settings, b);
    if (typeof next !== "string") db.settings = next;
    return next;
  });
  return typeof r === "string" ? bad(r) : Response.json(maskSettings(r));
});
