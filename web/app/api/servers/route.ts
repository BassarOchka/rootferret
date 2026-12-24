import { guarded } from "@/lib/auth";
import { newServer, publicServer, readDb, update } from "@/lib/db";
import { env, str } from "@/lib/input";

export const GET = guarded("viewer", async () => Response.json((await readDb()).servers.map(publicServer)));

/** The only response that ever contains the token. */
export const POST = guarded("admin", async (req) => {
  const b = await req.json().catch(() => ({}));
  const s = newServer(str(b.name), env(b.environment), str(b.project));
  await update((db) => { db.servers.push(s); });
  return Response.json({ id: s.id, name: s.name, token: s.token });
});
