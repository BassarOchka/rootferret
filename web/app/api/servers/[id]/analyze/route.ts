import { guarded } from "@/lib/auth";
import { describe } from "@/lib/cve/describe";
import { DATA_DIR, readDb } from "@/lib/db";
import { bad } from "@/lib/input";
import { askLlm, snapshot, SYSTEM, type Msg } from "@/lib/llm";
import { CVE_SEVERITIES, type CveSeverity } from "@/lib/types";

/** {severities, findings, messages}. Admin only: it spends the API key. */
export const POST = guarded("admin", async (req, { params }) => {
  const { id } = await params;
  const db = await readDb();
  const s = db.servers.find((x) => x.id === id);
  if (!s) return bad("not found", 404);
  if (!s.last_report) return bad("this server has not reported yet");
  const b = await req.json().catch(() => ({}));
  const sev = CVE_SEVERITIES.filter((x) => (b.severities ?? []).includes(x)) as CveSeverity[];
  const messages: Msg[] = (Array.isArray(b.messages) ? b.messages : [])
    .slice(-20)
    .map((m: any) => ({ role: m.role === "assistant" ? "assistant" : "user", content: String(m.content ?? "").slice(0, 20_000) }));
  while (messages[0]?.role === "assistant") messages.shift();
  if (!messages.length) return bad("empty message");
  const snap = snapshot(s, sev, b.findings !== false);
  messages[0] = { role: "user", content: `<server_snapshot>\n${snap.json(await describe(snap.ids, DATA_DIR))}\n</server_snapshot>\n\n${messages[0].content}` };
  try {
    return Response.json({ text: await askLlm(db.settings.llm, SYSTEM, messages), cves_sent: snap.cves, cves_total: snap.total });
  } catch (e: any) {
    return bad(e.message, 502);
  }
});
