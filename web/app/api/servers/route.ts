import { guarded } from "@/lib/auth";
import { newServer, publicServer, readDb, update } from "@/lib/db";
import { bad, env, str } from "@/lib/input";

export const GET = guarded("viewer", async () => Response.json((await readDb()).servers.map(publicServer)));

/** The only response that ever contains the token. */
export const POST = guarded("admin", async (req) => {
  const b = await req.json().catch(() => ({}));
  const { server, token } = newServer(str(b.name), env(b.environment), str(b.project), str(b.policy_id) || undefined);
  const ok = await update((db) => db.policies.some((p) => p.id === server.policy_id) && (db.addServer(server, token), true));
  if (!ok) return bad("no such policy");
  return Response.json({ id: server.id, name: server.name, token });
});
