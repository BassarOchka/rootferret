import { guarded } from "@/lib/auth";
import { publicServer, readDb, update } from "@/lib/db";
import { bad, env, str } from "@/lib/input";

export const GET = guarded("viewer", async (_req, { params }) => {
  const { id } = await params;
  const s = (await readDb()).servers.find((x) => x.id === id);
  return s ? Response.json(publicServer(s)) : bad("not found", 404);
});

export const PATCH = guarded("admin", async (req, { params }) => {
  const { id } = await params;
  const b = await req.json().catch(() => ({}));
  const ok = await update((db) => {
    const s = db.servers.find((x) => x.id === id);
    if (!s) return false;
    if (b.name !== undefined) s.name = str(b.name) || s.name;
    if (b.environment !== undefined) s.environment = env(b.environment);
    if (b.project !== undefined) s.project = str(b.project);
    return true;
  });
  return ok ? Response.json({ ok }) : bad("not found", 404);
});

export const DELETE = guarded("admin", async (_req, { params }) => {
  const { id } = await params;
  const ok = await update((db) => {
    const n = db.servers.length;
    db.servers = db.servers.filter((s) => s.id !== id);
    return db.servers.length < n;
  });
  return ok ? Response.json({ ok }) : bad("not found", 404);
});
