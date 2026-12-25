"use client";
import { useEffect, useState } from "react";
import type { Msg } from "@/lib/llm";
import { CVE_SEVERITIES, type CveSeverity } from "@/lib/types";
import { call } from "@/lib/util";
import { Ferret } from "./Ferret";
import { ErrorText } from "./ui";

const FIRST = "Analyze this server. What needs attention first, what is probably a false positive, and how do I verify and fix each point?";

// Conversations survive a visit to another page, but not a reload.
const chats = new Map<string, Msg[]>();

export function Analyst({ id }: { id: string }) {
  const [sevs, setSevs] = useState<CveSeverity[]>(["critical", "high"]);
  const [findings, setFindings] = useState(true);
  const [chat, setShown] = useState<Msg[]>(chats.get(id) ?? []);
  const setChat = (c: Msg[]) => { chats.set(id, c); setShown(c); };
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [typed, setTyped] = useState(Infinity); // how much of the last answer is on the page

  const length = chat.at(-1)?.role === "assistant" ? chat.at(-1)!.content.length : 0;
  const writing = !busy && typed < length;
  useEffect(() => {
    if (!writing) return;
    const t = setInterval(() => setTyped((n) => n + Math.max(3, Math.ceil(length / 100))), 40); // 4 seconds at most
    return () => clearInterval(t);
  }, [writing, length]);

  async function send(content: string) {
    const messages: Msg[] = [...chat, { role: "user", content }];
    setChat(messages); setBusy(true); setErr(""); setText("");
    try {
      const r = await call(`/api/servers/${id}/analyze`, "POST", { severities: sevs, findings, messages });
      setTyped(matchMedia("(prefers-reduced-motion: reduce)").matches ? Infinity : 0);
      setChat([...messages, { role: "assistant", content: r.text }]);
      setInfo(r.cves_total > r.cves_sent ? `The model saw the ${r.cves_sent} most severe of ${r.cves_total} matching CVEs.` : "");
    } catch (e: any) {
      setErr(e.message); setChat(chat); setText(content === FIRST ? "" : content);
    } finally { setBusy(false); }
  }
  const toggle = (s: CveSeverity) => setSevs(sevs.includes(s) ? sevs.filter((x) => x !== s) : [...sevs, s]);
  return (
    <section>
      <fieldset className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm" disabled={busy}>
        <legend className="hint mb-1">Send to the model: OS, open ports, CVEs exploited in attacks and</legend>
        <label className="flex items-center gap-1.5"><input type="checkbox" checked={findings} onChange={(e) => setFindings(e.target.checked)} /> security checks</label>
        {CVE_SEVERITIES.map((s) => <label key={s} className="flex items-center gap-1.5"><input type="checkbox" checked={sevs.includes(s)} onChange={() => toggle(s)} /> {s} CVEs</label>)}
      </fieldset>
      {chat.length === 0 && !busy && (
        <div className="my-6 flex flex-wrap items-center gap-x-6 gap-y-3">
          <Ferret kind="idle" />
          <div>
            <p className="mb-3 text-sm">Ask the ferret what this server is hiding.</p>
            <button className="btn btn-primary" onClick={() => send(FIRST)}>Analyze server</button>
          </div>
        </div>
      )}
      <div className="space-y-3" aria-live="polite" aria-busy={busy || writing}>
        {chat.map((m, i) => (
          <div key={i} className={`whitespace-pre-wrap break-words text-sm ${m.role === "user" ? "border-l-2 border-accent pl-3 text-muted dark:text-muted-dark" : "leading-relaxed"}`}>{writing && i === chat.length - 1 ? m.content.slice(0, typed) : m.content}</div>
        ))}
        {(busy || writing) && (
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <Ferret kind={busy ? "think" : "write"} />
            <p className="hint">{busy ? "The model is thinking. This can take a minute or two." : "Writing it down."}</p>
          </div>
        )}
      </div>
      {info && <p className="hint mt-2">{info}</p>}
      <ErrorText>{err}</ErrorText>
      <form className="mt-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); if (text.trim()) send(text.trim()); }}>
        <input aria-label="Question" className="field flex-1" placeholder="Ask about this server" value={text} onChange={(e) => setText(e.target.value)} disabled={busy} />
        <button className="btn" disabled={busy || !text.trim()}>Ask</button>
        {chat.length > 0 && <button type="button" className="btn" disabled={busy} onClick={() => { setChat([]); setInfo(""); }}>Clear</button>}
      </form>
      <p className="hint mt-2">Models make mistakes. Verify before you ignore a CVE or run a command.</p>
    </section>
  );
}
