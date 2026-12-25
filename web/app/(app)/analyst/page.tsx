import Link from "next/link";
import { Analyst } from "@/components/Analyst";
import { Ferret } from "@/components/Ferret";
import { ServerPicker } from "@/components/ServerPicker";
import { pageSession } from "@/lib/auth";
import { readDb } from "@/lib/db";

export default async function Page({ searchParams }: { searchParams: Promise<{ server?: string }> }) {
  await pageSession(true);
  const { server } = await searchParams;
  const db = await readDb();
  const list = db.servers.filter((s) => s.last_report).map((s) => ({ id: s.id, name: `${s.name || "server"}${s.environment ? ` (${s.environment})` : ""}` })).sort((a, b) => a.name.localeCompare(b.name));
  const id = list.find((s) => s.id === server)?.id ?? (list.length === 1 ? list[0].id : "");
  return (
    <div className="max-w-3xl">
      <h1 className="mb-1 text-lg font-medium">AI analyst</h1>
      <p className="hint mb-5">Explains what to fix first on one server, what is probably a false alarm and how to check. Nothing is sent until you press a button.</p>
      {!db.settings.llm.provider ? (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3"><Ferret kind="idle" /><p className="text-sm">Connect OpenRouter, OpenAI, Anthropic or a local model in <Link href="/settings" className="text-accent underline">Settings</Link>.</p></div>
      ) : !list.length ? (
        <p className="text-sm">No server has sent a report yet.</p>
      ) : (
        <>
          <ServerPicker list={list} value={id} />
          {id ? <Analyst key={id} id={id} /> : <div className="flex flex-wrap items-center gap-x-6 gap-y-3"><Ferret kind="idle" /><p className="text-sm">Choose a server to begin.</p></div>}
        </>
      )}
    </div>
  );
}
