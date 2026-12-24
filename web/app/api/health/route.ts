import { readDb } from "@/lib/db";
export const dynamic = "force-dynamic";
export async function GET() {
  try {
    await readDb();
    return Response.json({ ok: true });
  } catch {
    return Response.json({ ok: false }, { status: 500 });
  }
}
