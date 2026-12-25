import { login } from "@/lib/auth";
import { readJson } from "@/lib/input";
export async function POST(req: Request) {
  const b = (await readJson(req, 10_000)) ?? {};
  const err = await login(String(b.username ?? "").trim(), String(b.password ?? ""));
  return err ? Response.json({ error: err.error }, { status: err.status }) : Response.json({ ok: true });
}
