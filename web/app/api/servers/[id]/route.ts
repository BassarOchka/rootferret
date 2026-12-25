import { plainAlert } from "@/lib/alert";
import { guarded } from "@/lib/auth";
import { publicServer, pushEvent, readDb, update } from "@/lib/db";
import { bad, env, str } from "@/lib/input";
import { notify } from "@/lib/notify";
import { policyOf, weakened } from "@/lib/policy";
import type { Server, Settings } from "@/lib/types";

export const GET = guarded("viewer", async (_req, { params }) => {
  const { id } = await params;
  const s = (await readDb()).server(id);
  return s ? Response.json(publicServer(s)) : bad("not found", 404);
});

export const PATCH = guarded("admin", async (req, { params }, user) => {
  const { id } = await params;
  const b = await req.json().catch(() => ({}));
  let alert: { settings: Settings; server: Server; text: string } | undefined;
  const ok = await update((db) => {
    const s = db.server(id);
    if (!s) return false;
    if (b.name !== undefined) s.name = str(b.name) || s.name;
    if (b.environment !== undefined) s.environment = env(b.environment);
    if (b.project !== undefined) s.project = str(b.project);
    const to = db.policies.find((p) => p.id === b.policy_id);
    const from = policyOf(db.policies, s);
    if (to && to.id !== from.id) {
      s.policy_id = to.id;
      const off = weakened(from, to);
      const text = `policy changed from "${from.name}" to "${to.name}" by ${user.username}${off.length ? `, which switches off: ${off.join(", ")}` : ""}`;
      pushEvent(db, s, "policy", off.length ? "warn" : "info", text);
      if (off.length && db.settings.alerts.config_changes) alert = { settings: db.settings, server: s, text };
    }
    return true;
  });
  if (alert) void notify(alert.settings, alert.server, plainAlert("warn", "checks switched off", alert.text));
  return ok ? Response.json({ ok }) : bad("not found", 404);
});

export const DELETE = guarded("admin", async (_req, { params }) => {
  const { id } = await params;
  const ok = await update((db) => db.deleteServer(id));
  return ok ? Response.json({ ok }) : bad("not found", 404);
});
