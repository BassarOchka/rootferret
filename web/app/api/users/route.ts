import { guarded, makeUser, startSession } from "@/lib/auth";
import { readDb, update } from "@/lib/db";
import { bad, str } from "@/lib/input";
import type { Role } from "@/lib/types";

export const GET = guarded("admin", async () =>
  Response.json((await readDb()).users.map(({ username, role }) => ({ username, role }))));

/** Creates a user, or sets a new password and role for an existing one. */
export const POST = guarded("admin", async (req, _ctx, me) => {
  const b = await req.json().catch(() => ({}));
  const username = str(b.username, 64);
  const role: Role = b.role === "admin" ? "admin" : "viewer";
  if (!/^[\w.@-]{2,64}$/.test(username)) return bad("username: 2-64 letters, digits or . _ @ -");
  if (String(b.password ?? "").length > 1024) return bad("password is too long");
  if (String(b.password ?? "").length < 10) return bad("password must be at least 10 characters");
  const u = await makeUser(username, String(b.password), role);
  const ok = await update((db) => {
    const others = db.users.filter((x) => x.username !== username);
    if (role !== "admin" && !others.some((x) => x.role === "admin")) return false;
    db.users = [...others, u];
    return true;
  });
  if (!ok) return bad("at least one local admin has to remain");
  if (me.username === username) await startSession(username, role, false); // new password ended this session
  return Response.json({ ok });
});

export const DELETE = guarded("admin", async (req) => {
  const username = new URL(req.url).searchParams.get("username");
  const ok = await update((db) => {
    const rest = db.users.filter((x) => x.username !== username);
    if (!rest.some((x) => x.role === "admin")) return false;
    db.users = rest;
    return true;
  });
  return ok ? Response.json({ ok }) : bad("at least one local admin has to remain");
});
