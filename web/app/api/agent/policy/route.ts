import { readDb } from "@/lib/db";
import { forAgent, policyOf } from "@/lib/policy";

export const dynamic = "force-dynamic";

/** Asked for once by a starting agent; later the policy comes with every report. */
export async function GET(req: Request) {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
  const db = await readDb();
  const s = token && db.serverByToken(token);
  if (!s) return Response.json({ error: "unknown token" }, { status: 403 });
  return Response.json({ policy: forAgent(policyOf(db.policies, s)) });
}
