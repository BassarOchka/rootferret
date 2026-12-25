import { plainAlert } from "@/lib/alert";
import { guarded } from "@/lib/auth";
import { readDb } from "@/lib/db";
import { bad } from "@/lib/input";
import { askLlm } from "@/lib/llm";
import { sendTo } from "@/lib/notify";

/** Tries a saved channel or the AI provider and reports the real error. */
export const POST = guarded("admin", async (req) => {
  const { target } = await req.json().catch(() => ({}));
  const { settings } = await readDb();
  try {
    if (target === "llm") return Response.json({ message: `Model answered: ${(await askLlm(settings.llm, "Reply with one short sentence.", [{ role: "user", content: "Say that the connection works." }])).slice(0, 200)}` });
    if (!["slack", "telegram", "webhook", "email"].includes(target)) return bad("unknown target");
    await sendTo(target, settings, plainAlert("info", "RootFerret test", "Alerts will arrive here."));
    return Response.json({ message: "Sent. Check that it arrived." });
  } catch (e: any) {
    return bad(e.message, 502);
  }
});
