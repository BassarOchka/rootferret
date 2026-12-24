import { makeUser, startSession } from "@/lib/auth";
import { update } from "@/lib/db";

/** Creates the first admin. Closed for good once any user exists. */
export async function POST(req: Request) {
  const b = await req.json().catch(() => ({}));
  const username = String(b.username ?? "").trim();
  const password = String(b.password ?? "");
  if (!/^[\w.@-]{2,64}$/.test(username)) return Response.json({ error: "username: 2-64 letters, digits or . _ @ -" }, { status: 400 });
  if (password.length < 10) return Response.json({ error: "password must be at least 10 characters" }, { status: 400 });
  const user = await makeUser(username, password, "admin");
  const ok = await update((db) => (db.users.length ? false : !!db.users.push(user)));
  if (!ok) return Response.json({ error: "setup is already done" }, { status: 409 });
  await startSession(username, "admin", false);
  return Response.json({ ok: true });
}
