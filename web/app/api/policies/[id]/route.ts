import { plainAlert } from "@/lib/alert";
import { guarded } from "@/lib/auth";
import { pushEvent, update } from "@/lib/db";
import { bad, readJson } from "@/lib/input";
import { notify } from "@/lib/notify";
import { cleanPolicy, DEFAULT_POLICY, policyOf, weakened } from "@/lib/policy";
import type { Settings } from "@/lib/types";

export const PUT = guarded("admin", async (req, { params }, user) => {
  const { id } = await params;
  const p = cleanPolicy(id, await readJson(req, 20_000));
  if (!p) return bad("a policy needs a name");
  let alert: { settings: Settings; text: string } | undefined;
  const error = await update((db) => {
    const i = db.policies.findIndex((x) => x.id === id);
    if (i < 0) return "not found";
    if (db.policies.some((x) => x.name === p.name && x.id !== id)) return "this name is taken";
    const off = weakened(db.policies[i], p);
    db.policies[i] = p;
    const text = `policy changed by ${user.username}${off.length ? `, which switches off: ${off.join(", ")}` : ""}`;
    pushEvent(db, { id: "", name: p.name }, "policy", off.length ? "warn" : "info", text);
    if (off.length && db.settings.alerts.config_changes) alert = { settings: db.settings, text };
    return "";
  });
  if (error) return bad(error, error === "not found" ? 404 : 400);
  if (alert) void notify(alert.settings, { id: "", name: `policy ${p.name}`, environment: "" }, plainAlert("warn", "checks switched off", alert.text));
  return Response.json(p);
});

export const DELETE = guarded("admin", async (_req, { params }, user) => {
  const { id } = await params;
  if (id === DEFAULT_POLICY) return bad("the default policy can't be deleted");
  const error = await update((db) => {
    const p = db.policies.find((x) => x.id === id);
    if (!p) return "not found";
    if (db.servers.some((s) => policyOf(db.policies, s).id === id)) return "servers still use this policy: give them another one first";
    db.policies = db.policies.filter((x) => x.id !== id);
    pushEvent(db, { id: "", name: p.name }, "policy", "info", `policy deleted by ${user.username}`);
    return "";
  });
  return error ? bad(error, error === "not found" ? 404 : 400) : Response.json({ ok: true });
});
