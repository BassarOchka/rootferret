import { randomBytes } from "node:crypto";
import { guarded } from "@/lib/auth";
import { pushEvent, readDb, update } from "@/lib/db";
import { bad, readJson } from "@/lib/input";
import { cleanPolicy } from "@/lib/policy";

export const GET = guarded("viewer", async () => Response.json((await readDb()).policies));

export const POST = guarded("admin", async (req, _ctx, user) => {
  const p = cleanPolicy(randomBytes(6).toString("hex"), await readJson(req, 20_000));
  if (!p) return bad("a policy needs a name");
  const error = await update((db) => {
    if (db.policies.length >= 100) return "there are 100 policies already";
    if (db.policies.some((x) => x.name === p.name)) return "this name is taken";
    db.policies.push(p);
    pushEvent(db, { id: "", name: p.name }, "policy", "info", `policy created by ${user.username}`);
    return "";
  });
  return error ? bad(error) : Response.json(p);
});
