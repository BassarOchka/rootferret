import { login } from "@/lib/auth";
export async function POST(req: Request) {
  const b = await req.json().catch(() => ({}));
  const err = await login(String(b.username ?? "").trim(), String(b.password ?? ""));
  return err ? Response.json({ error: err.error }, { status: err.status }) : Response.json({ ok: true });
}
